#![deny(unsafe_code)]

use std::sync::Mutex;

use policy_ir::{
    intersect_effective_policy, parse_k8s_netpol, parse_k8s_rbac, parse_policy, parse_scp_policy,
    Dialect, PolicyIr,
};
use policy_smt::{
    audit_policy as smt_audit_policy, check_subsumes as smt_check_subsumes,
    detect_shadowed_rules as smt_detect_shadowed_rules, diff_classify as smt_diff_classify,
    diff_policies as smt_diff_policies, emit_diff_smtlib2, shadow_report_to_sarif,
    solver::DEFAULT_TIMEOUT_MS, ShadowReport, SmtError, Z3Solver,
};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyString, PyTuple};
use serde_json::Value;

fn parse_dialect(dialect: &str) -> PyResult<Dialect> {
    match dialect.to_ascii_lowercase().as_str() {
        "iam" => Ok(Dialect::Iam),
        "envoy" => Ok(Dialect::Envoy),
        "cidr" => Ok(Dialect::Cidr),
        "scp" => Ok(Dialect::AwsScp),
        "k8s-rbac" => Ok(Dialect::K8sRbac),
        "k8s-netpol" => Ok(Dialect::K8sNetworkPolicy),
        other => Err(PyValueError::new_err(format!(
            "unsupported dialect `{other}` (expected `iam`, `envoy`, `cidr`, `scp`, `k8s-rbac`, or `k8s-netpol`)"
        ))),
    }
}

fn parse_output_format(format: &str) -> PyResult<bool> {
    match format.to_ascii_lowercase().as_str() {
        "json" => Ok(false),
        "sarif" => Ok(true),
        other => Err(PyValueError::new_err(format!(
            "unsupported format `{other}` (expected `json` or `sarif`)"
        ))),
    }
}

fn extract_scp_layers(obj: &Bound<'_, PyAny>) -> PyResult<Vec<Vec<String>>> {
    if obj.is_instance_of::<PyString>()
        || (!obj.is_instance_of::<PyList>() && !obj.is_instance_of::<PyTuple>())
    {
        return Err(PyValueError::new_err(
            "expected list[str] or list[list[str]] for SCP hierarchy layers",
        ));
    }

    if let Ok(flat) = obj.extract::<Vec<String>>() {
        if flat.is_empty() {
            return Err(PyValueError::new_err(
                "SCP hierarchy must contain at least one layer",
            ));
        }
        return Ok(flat.into_iter().map(|s| vec![s]).collect());
    }

    if let Ok(nested) = obj.extract::<Vec<Vec<String>>>() {
        if nested.is_empty() {
            return Err(PyValueError::new_err(
                "SCP hierarchy must contain at least one layer",
            ));
        }
        for (idx, layer) in nested.iter().enumerate() {
            if layer.is_empty() {
                return Err(PyValueError::new_err(format!(
                    "SCP hierarchy layer {idx} must contain at least one attached SCP"
                )));
            }
        }
        return Ok(nested);
    }

    Err(PyValueError::new_err(
        "expected list[str] or list[list[str]] for SCP hierarchy layers",
    ))
}

fn build_effective_scp(scps: &Bound<'_, PyAny>, identity: &str) -> PyResult<PolicyIr> {
    let raw_layers = extract_scp_layers(scps)?;
    let mut parsed_layers: Vec<Vec<PolicyIr>> = Vec::with_capacity(raw_layers.len());
    for layer in &raw_layers {
        let mut parsed = Vec::with_capacity(layer.len());
        for raw_scp in layer {
            parsed
                .push(parse_scp_policy(raw_scp).map_err(|e| PyValueError::new_err(e.to_string()))?);
        }
        parsed_layers.push(parsed);
    }
    let id_ir =
        parse_policy(Dialect::Iam, identity).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let refs: Vec<&[PolicyIr]> = parsed_layers.iter().map(Vec::as_slice).collect();
    intersect_effective_policy(&refs, &id_ir).map_err(|e| PyValueError::new_err(e.to_string()))
}

fn detect_k8s_dialect(src: &str) -> PyResult<Dialect> {
    let val: Value =
        serde_json::from_str(src).map_err(|e| PyValueError::new_err(format!("JSON error: {e}")))?;
    let kind = val
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| PyValueError::new_err("missing string `kind` in Kubernetes manifest"))?;
    match kind {
        "Role" | "ClusterRole" => Ok(Dialect::K8sRbac),
        "NetworkPolicy" => Ok(Dialect::K8sNetworkPolicy),
        other if other == "List" || other.ends_with("List") || other == "AdmissionReview" => {
            Err(PyValueError::new_err(format!(
                "unsupported Kubernetes wrapper kind `{other}`; extract a single Role, ClusterRole, or NetworkPolicy object"
            )))
        }
        other => Err(PyValueError::new_err(format!(
            "unsupported Kubernetes kind `{other}` (expected `Role`, `ClusterRole`, or `NetworkPolicy`)"
        ))),
    }
}

fn parse_k8s_pair(
    old_manifest: &str,
    new_manifest: &str,
    kind: &str,
) -> PyResult<(PolicyIr, PolicyIr)> {
    match kind.to_ascii_lowercase().as_str() {
        "rbac" => {
            let old_ir =
                parse_k8s_rbac(old_manifest).map_err(|e| PyValueError::new_err(e.to_string()))?;
            let new_ir =
                parse_k8s_rbac(new_manifest).map_err(|e| PyValueError::new_err(e.to_string()))?;
            Ok((old_ir, new_ir))
        }
        "netpol" => {
            let old_ir =
                parse_k8s_netpol(old_manifest).map_err(|e| PyValueError::new_err(e.to_string()))?;
            let new_ir =
                parse_k8s_netpol(new_manifest).map_err(|e| PyValueError::new_err(e.to_string()))?;
            Ok((old_ir, new_ir))
        }
        "auto" => {
            let old_d = detect_k8s_dialect(old_manifest)?;
            let new_d = detect_k8s_dialect(new_manifest)?;
            if old_d != new_d {
                return Err(PyValueError::new_err(
                    "mismatched Kubernetes manifest kinds: both manifests must be RBAC (Role/ClusterRole) or both NetworkPolicy",
                ));
            }
            let old_ir = parse_policy(old_d, old_manifest)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            let new_ir = parse_policy(new_d, new_manifest)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            Ok((old_ir, new_ir))
        }
        other => Err(PyValueError::new_err(format!(
            "unsupported Kubernetes kind `{other}` (expected `auto`, `rbac`, or `netpol`)"
        ))),
    }
}

fn smt_err_to_py(err: SmtError) -> PyErr {
    match err {
        SmtError::Parse(e) => PyValueError::new_err(e.to_string()),
        other => PyRuntimeError::new_err(other.to_string()),
    }
}

fn json_to_py(py: Python<'_>, val: &Value) -> PyResult<Py<PyAny>> {
    match val {
        Value::Null => Ok(py.None()),
        Value::Bool(b) => Ok((*b).into_pyobject(py)?.to_owned().into_any().unbind()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any().unbind())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any().unbind())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any().unbind())
            } else {
                Err(PyRuntimeError::new_err("unsupported JSON number"))
            }
        }
        Value::String(s) => Ok(s.into_pyobject(py)?.into_any().unbind()),
        Value::Array(arr) => {
            let list = PyList::empty(py);
            for item in arr {
                list.append(json_to_py(py, item)?)?;
            }
            Ok(list.into_any().unbind())
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, json_to_py(py, v)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

fn to_py_json<T: serde::Serialize>(py: Python<'_>, value: &T) -> PyResult<Py<PyAny>> {
    let jv = serde_json::to_value(value).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    json_to_py(py, &jv)
}

fn format_shadow_py(
    py: Python<'_>,
    report: &ShadowReport,
    as_sarif: bool,
    artifact_uri: &str,
) -> PyResult<Py<PyAny>> {
    if as_sarif {
        let sarif = shadow_report_to_sarif(report, artifact_uri);
        json_to_py(py, &sarif)
    } else {
        to_py_json(py, report)
    }
}

#[pyfunction]
#[pyo3(signature = (old_policy, new_policy, dialect="iam"))]
fn diff_policies(
    py: Python<'_>,
    old_policy: &str,
    new_policy: &str,
    dialect: &str,
) -> PyResult<Py<PyAny>> {
    let d = parse_dialect(dialect)?;
    let old_ir = parse_policy(d, old_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let new_ir = parse_policy(d, new_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let verdict = py
        .detach(|| smt_diff_policies(&old_ir, &new_ir))
        .map_err(smt_err_to_py)?;
    to_py_json(py, &verdict)
}

#[pyfunction]
#[pyo3(signature = (old_policy, new_policy, dialect="iam"))]
fn diff_classify(
    py: Python<'_>,
    old_policy: &str,
    new_policy: &str,
    dialect: &str,
) -> PyResult<Py<PyAny>> {
    let d = parse_dialect(dialect)?;
    let old_ir = parse_policy(d, old_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let new_ir = parse_policy(d, new_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let report = py
        .detach(|| smt_diff_classify(&old_ir, &new_ir))
        .map_err(smt_err_to_py)?;
    to_py_json(py, &report)
}

#[pyfunction]
#[pyo3(signature = (candidate_policy, boundary_policy, dialect="iam"))]
fn check_subsumes(
    py: Python<'_>,
    candidate_policy: &str,
    boundary_policy: &str,
    dialect: &str,
) -> PyResult<Py<PyAny>> {
    let d = parse_dialect(dialect)?;
    let cand_ir =
        parse_policy(d, candidate_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let bound_ir =
        parse_policy(d, boundary_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let verdict = py
        .detach(|| smt_check_subsumes(&cand_ir, &bound_ir))
        .map_err(smt_err_to_py)?;
    to_py_json(py, &verdict)
}

#[pyfunction]
#[pyo3(signature = (policy, dialect="iam"))]
fn audit_policy(py: Python<'_>, policy: &str, dialect: &str) -> PyResult<Py<PyAny>> {
    let d = parse_dialect(dialect)?;
    let ir = parse_policy(d, policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let findings = py.detach(|| smt_audit_policy(&ir)).map_err(smt_err_to_py)?;
    to_py_json(py, &findings)
}

#[pyfunction]
#[pyo3(signature = (policy, dialect="iam", format="json", artifact_uri="policy.json"))]
fn detect_shadowed_rules(
    py: Python<'_>,
    policy: &str,
    dialect: &str,
    format: &str,
    artifact_uri: &str,
) -> PyResult<Py<PyAny>> {
    let d = parse_dialect(dialect)?;
    let as_sarif = parse_output_format(format)?;
    let ir = parse_policy(d, policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let report = py
        .detach(|| smt_detect_shadowed_rules(&ir))
        .map_err(smt_err_to_py)?;
    format_shadow_py(py, &report, as_sarif, artifact_uri)
}

#[pyfunction]
#[pyo3(signature = (old_scps, old_identity, new_scps, new_identity=None))]
fn check_scp(
    py: Python<'_>,
    old_scps: &Bound<'_, PyAny>,
    old_identity: &str,
    new_scps: &Bound<'_, PyAny>,
    new_identity: Option<&str>,
) -> PyResult<Py<PyAny>> {
    let old_eff = build_effective_scp(old_scps, old_identity)?;
    let new_eff = build_effective_scp(new_scps, new_identity.unwrap_or(old_identity))?;
    let report = py
        .detach(|| smt_diff_classify(&old_eff, &new_eff))
        .map_err(smt_err_to_py)?;
    to_py_json(py, &report)
}

#[pyfunction]
#[pyo3(signature = (scps, identity, format="json", artifact_uri="scp.json"))]
fn shadowed_scp(
    py: Python<'_>,
    scps: &Bound<'_, PyAny>,
    identity: &str,
    format: &str,
    artifact_uri: &str,
) -> PyResult<Py<PyAny>> {
    let as_sarif = parse_output_format(format)?;
    let eff = build_effective_scp(scps, identity)?;
    let report = py
        .detach(|| smt_detect_shadowed_rules(&eff))
        .map_err(smt_err_to_py)?;
    format_shadow_py(py, &report, as_sarif, artifact_uri)
}

#[pyfunction]
#[pyo3(signature = (old_manifest, new_manifest, kind="auto"))]
fn check_k8s(
    py: Python<'_>,
    old_manifest: &str,
    new_manifest: &str,
    kind: &str,
) -> PyResult<Py<PyAny>> {
    let (old_ir, new_ir) = parse_k8s_pair(old_manifest, new_manifest, kind)?;
    let report = py
        .detach(|| smt_diff_classify(&old_ir, &new_ir))
        .map_err(smt_err_to_py)?;
    to_py_json(py, &report)
}

#[pyfunction]
#[pyo3(signature = (old_policy, new_policy, dialect="iam"))]
fn emit_smtlib2(old_policy: &str, new_policy: &str, dialect: &str) -> PyResult<String> {
    let d = parse_dialect(dialect)?;
    let old_ir = parse_policy(d, old_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let new_ir = parse_policy(d, new_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
    emit_diff_smtlib2(&old_ir, &new_ir).map_err(smt_err_to_py)
}

/// Reusable warm Z3 prover instance for repeated low-latency checks in Python.
#[pyclass]
struct PolicyProver {
    solver: Mutex<Z3Solver>,
}

impl PolicyProver {
    fn with_solver<T, F>(&self, py: Python<'_>, f: F) -> PyResult<T>
    where
        F: FnOnce(&mut Z3Solver) -> Result<T, SmtError> + Send,
        T: Send,
    {
        py.detach(|| {
            let mut guard = self
                .solver
                .lock()
                .map_err(|_| SmtError::SolverProtocol("solver mutex poisoned".to_string()))?;
            f(&mut guard)
        })
        .map_err(smt_err_to_py)
    }
}

#[pymethods]
impl PolicyProver {
    #[new]
    #[pyo3(signature = (timeout_ms=DEFAULT_TIMEOUT_MS))]
    fn new(timeout_ms: u64) -> PyResult<Self> {
        let solver = Z3Solver::with_timeout(timeout_ms).map_err(smt_err_to_py)?;
        Ok(Self {
            solver: Mutex::new(solver),
        })
    }

    #[pyo3(signature = (old_policy, new_policy, dialect="iam"))]
    fn diff_policies(
        &self,
        py: Python<'_>,
        old_policy: &str,
        new_policy: &str,
        dialect: &str,
    ) -> PyResult<Py<PyAny>> {
        let d = parse_dialect(dialect)?;
        let old_ir =
            parse_policy(d, old_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let new_ir =
            parse_policy(d, new_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let verdict = self.with_solver(py, |s| s.diff_policies(&old_ir, &new_ir))?;
        to_py_json(py, &verdict)
    }

    #[pyo3(signature = (old_policy, new_policy, dialect="iam"))]
    fn diff_classify(
        &self,
        py: Python<'_>,
        old_policy: &str,
        new_policy: &str,
        dialect: &str,
    ) -> PyResult<Py<PyAny>> {
        let d = parse_dialect(dialect)?;
        let old_ir =
            parse_policy(d, old_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let new_ir =
            parse_policy(d, new_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let report = self.with_solver(py, |s| s.diff_classify(&old_ir, &new_ir))?;
        to_py_json(py, &report)
    }

    #[pyo3(signature = (candidate_policy, boundary_policy, dialect="iam"))]
    fn check_subsumes(
        &self,
        py: Python<'_>,
        candidate_policy: &str,
        boundary_policy: &str,
        dialect: &str,
    ) -> PyResult<Py<PyAny>> {
        let d = parse_dialect(dialect)?;
        let cand_ir =
            parse_policy(d, candidate_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let bound_ir =
            parse_policy(d, boundary_policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let verdict = self.with_solver(py, |s| s.check_subsumes(&cand_ir, &bound_ir))?;
        to_py_json(py, &verdict)
    }

    #[pyo3(signature = (policy, dialect="iam"))]
    fn audit_policy(&self, py: Python<'_>, policy: &str, dialect: &str) -> PyResult<Py<PyAny>> {
        let d = parse_dialect(dialect)?;
        let ir = parse_policy(d, policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let findings = self.with_solver(py, |s| s.audit_policy(&ir))?;
        to_py_json(py, &findings)
    }

    #[pyo3(signature = (policy, dialect="iam", format="json", artifact_uri="policy.json"))]
    fn detect_shadowed_rules(
        &self,
        py: Python<'_>,
        policy: &str,
        dialect: &str,
        format: &str,
        artifact_uri: &str,
    ) -> PyResult<Py<PyAny>> {
        let d = parse_dialect(dialect)?;
        let as_sarif = parse_output_format(format)?;
        let ir = parse_policy(d, policy).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let report = self.with_solver(py, |s| s.detect_shadowed_rules(&ir))?;
        format_shadow_py(py, &report, as_sarif, artifact_uri)
    }

    #[pyo3(signature = (old_scps, old_identity, new_scps, new_identity=None))]
    fn check_scp(
        &self,
        py: Python<'_>,
        old_scps: &Bound<'_, PyAny>,
        old_identity: &str,
        new_scps: &Bound<'_, PyAny>,
        new_identity: Option<&str>,
    ) -> PyResult<Py<PyAny>> {
        let old_eff = build_effective_scp(old_scps, old_identity)?;
        let new_eff = build_effective_scp(new_scps, new_identity.unwrap_or(old_identity))?;
        let report = self.with_solver(py, |s| s.diff_classify(&old_eff, &new_eff))?;
        to_py_json(py, &report)
    }

    #[pyo3(signature = (scps, identity, format="json", artifact_uri="scp.json"))]
    fn shadowed_scp(
        &self,
        py: Python<'_>,
        scps: &Bound<'_, PyAny>,
        identity: &str,
        format: &str,
        artifact_uri: &str,
    ) -> PyResult<Py<PyAny>> {
        let as_sarif = parse_output_format(format)?;
        let eff = build_effective_scp(scps, identity)?;
        let report = self.with_solver(py, |s| s.detect_shadowed_rules(&eff))?;
        format_shadow_py(py, &report, as_sarif, artifact_uri)
    }

    #[pyo3(signature = (old_manifest, new_manifest, kind="auto"))]
    fn check_k8s(
        &self,
        py: Python<'_>,
        old_manifest: &str,
        new_manifest: &str,
        kind: &str,
    ) -> PyResult<Py<PyAny>> {
        let (old_ir, new_ir) = parse_k8s_pair(old_manifest, new_manifest, kind)?;
        let report = self.with_solver(py, |s| s.diff_classify(&old_ir, &new_ir))?;
        to_py_json(py, &report)
    }
}

#[pymodule]
fn smt_policy_equiv(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(diff_policies, m)?)?;
    m.add_function(wrap_pyfunction!(diff_classify, m)?)?;
    m.add_function(wrap_pyfunction!(check_subsumes, m)?)?;
    m.add_function(wrap_pyfunction!(audit_policy, m)?)?;
    m.add_function(wrap_pyfunction!(detect_shadowed_rules, m)?)?;
    m.add_function(wrap_pyfunction!(check_scp, m)?)?;
    m.add_function(wrap_pyfunction!(shadowed_scp, m)?)?;
    m.add_function(wrap_pyfunction!(check_k8s, m)?)?;
    m.add_function(wrap_pyfunction!(emit_smtlib2, m)?)?;
    m.add_class::<PolicyProver>()?;
    Ok(())
}
