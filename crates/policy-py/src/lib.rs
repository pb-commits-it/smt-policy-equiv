#![deny(unsafe_code)]

use std::sync::Mutex;

use policy_ir::{parse_policy, Dialect};
use policy_smt::{
    audit_policy as smt_audit_policy, check_subsumes as smt_check_subsumes,
    diff_policies as smt_diff_policies, emit_diff_smtlib2, solver::DEFAULT_TIMEOUT_MS, SmtError,
    Z3Solver,
};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use serde_json::Value;

fn parse_dialect(dialect: &str) -> PyResult<Dialect> {
    match dialect.to_ascii_lowercase().as_str() {
        "iam" => Ok(Dialect::Iam),
        "envoy" => Ok(Dialect::Envoy),
        "cidr" => Ok(Dialect::Cidr),
        other => Err(PyValueError::new_err(format!(
            "unsupported dialect `{other}` (expected `iam`, `envoy`, or `cidr`)"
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
        let verdict = py
            .detach(|| {
                let mut guard = self
                    .solver
                    .lock()
                    .map_err(|_| SmtError::SolverProtocol("solver mutex poisoned".to_string()))?;
                guard.diff_policies(&old_ir, &new_ir)
            })
            .map_err(smt_err_to_py)?;
        to_py_json(py, &verdict)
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
        let verdict = py
            .detach(|| {
                let mut guard = self
                    .solver
                    .lock()
                    .map_err(|_| SmtError::SolverProtocol("solver mutex poisoned".to_string()))?;
                guard.check_subsumes(&cand_ir, &bound_ir)
            })
            .map_err(smt_err_to_py)?;
        to_py_json(py, &verdict)
    }
}

#[pymodule]
fn smt_policy_equiv(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(diff_policies, m)?)?;
    m.add_function(wrap_pyfunction!(check_subsumes, m)?)?;
    m.add_function(wrap_pyfunction!(audit_policy, m)?)?;
    m.add_function(wrap_pyfunction!(emit_smtlib2, m)?)?;
    m.add_class::<PolicyProver>()?;
    Ok(())
}
