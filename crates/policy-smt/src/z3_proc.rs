use std::collections::BTreeMap;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use crate::error::SmtError;
use crate::sexpr::{extract_value_bindings, read_sexpr, SExpr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SatStatus {
    Sat,
    Unsat,
    Unknown,
}

/// Resolve the Z3 executable path.
/// Release builds only consult `Z3_BIN` and `PATH` to prevent untrusted working-directory binary planting
/// and to avoid embedding build-host filesystem paths into release artifacts.
pub fn resolve_z3_bin() -> PathBuf {
    if let Ok(p) = std::env::var("Z3_BIN") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    #[cfg(any(test, debug_assertions))]
    {
        if let Ok(cwd) = std::env::current_dir() {
            for ancestor in cwd.ancestors().take(4) {
                let candidate = ancestor.join(".toolchain/bin/z3");
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
        let manifest_local =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.toolchain/bin/z3");
        if manifest_local.is_file() {
            return manifest_local;
        }
    }
    PathBuf::from("z3")
}

/// Persistent warm `z3 -smt2 -in` subprocess with hard wall-clock deadline enforcement and echo sync.
pub struct Z3Process {
    z3_bin: PathBuf,
    timeout_ms: u64,
    sync_seq: u64,
    child: Child,
    stdin: BufWriter<ChildStdin>,
    rx: Receiver<Result<SExpr, SmtError>>,
    reader_thread: Option<JoinHandle<()>>,
}

impl Z3Process {
    pub fn spawn(z3_bin: &Path, timeout_ms: u64) -> Result<Self, SmtError> {
        let mut child = Command::new(z3_bin)
            .args(["-smt2", "-in"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| SmtError::SolverNotFound(format!("{}: {e}", z3_bin.display())))?;

        let stdin = BufWriter::new(
            child
                .stdin
                .take()
                .ok_or_else(|| SmtError::SolverProtocol("failed to capture z3 stdin".into()))?,
        );
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| SmtError::SolverProtocol("failed to capture z3 stdout".into()))?,
        );
        let (tx, rx) = mpsc::channel();
        let reader_thread = thread::spawn(move || {
            let mut reader = stdout;
            loop {
                let res = read_sexpr(&mut reader);
                let is_err = res.is_err();
                if tx.send(res).is_err() || is_err {
                    break;
                }
            }
        });

        Ok(Self {
            z3_bin: z3_bin.to_path_buf(),
            timeout_ms,
            sync_seq: 0,
            child,
            stdin,
            rx,
            reader_thread: Some(reader_thread),
        })
    }

    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    pub fn respawn(&mut self) -> Result<(), SmtError> {
        self.terminate_child();
        let fresh = Self::spawn(&self.z3_bin, self.timeout_ms)?;
        *self = fresh;
        Ok(())
    }

    pub fn send(&mut self, script: &str) -> Result<(), SmtError> {
        self.stdin.write_all(script.as_bytes())?;
        if !script.ends_with('\n') {
            self.stdin.write_all(b"\n")?;
        }
        self.stdin.flush()?;
        Ok(())
    }

    pub fn reset(&mut self, deadline: Instant) -> Result<(), SmtError> {
        let rem_ms = remaining_ms(deadline, self.timeout_ms)?;
        self.sync_seq = self.sync_seq.wrapping_add(1);
        let token = format!("__sync_{}__", self.sync_seq);
        let cmd = format!("(reset)\n(set-option :timeout {rem_ms})\n(echo \"{token}\")\n");
        if self.send(&cmd).is_err() {
            self.respawn()?;
            let fresh_cmd = format!("(set-option :timeout {rem_ms})\n(echo \"{token}\")\n");
            self.send(&fresh_cmd)?;
        }
        let resp = self.read_deadline(deadline)?;
        match resp {
            SExpr::Str(ref s) | SExpr::Atom(ref s) if s == &token => Ok(()),
            other => Err(SmtError::SolverProtocol(format!(
                "desynchronized Z3 pipe: expected echo `{token}`, got {other:?}"
            ))),
        }
    }

    pub fn check_sat(&mut self, deadline: Instant) -> Result<SatStatus, SmtError> {
        self.check_sat_cmd("(check-sat)", deadline)
    }

    pub fn check_sat_tactic(
        &mut self,
        tactic: &str,
        deadline: Instant,
    ) -> Result<SatStatus, SmtError> {
        self.check_sat_cmd(&format!("(check-sat-using {tactic})"), deadline)
    }

    fn check_sat_cmd(&mut self, cmd: &str, deadline: Instant) -> Result<SatStatus, SmtError> {
        let _ = remaining_ms(deadline, self.timeout_ms)?;
        self.send(cmd)?;
        let resp = self.read_deadline(deadline)?;
        match resp {
            SExpr::Atom(ref a) if a == "sat" => Ok(SatStatus::Sat),
            SExpr::Atom(ref a) if a == "unsat" => Ok(SatStatus::Unsat),
            SExpr::Atom(ref a) if a == "unknown" => Ok(SatStatus::Unknown),
            other => Err(SmtError::SolverProtocol(format!(
                "unexpected check-sat output: {other:?}"
            ))),
        }
    }

    pub fn reason_unknown(&mut self, deadline: Instant) -> String {
        if self.send("(get-info :reason-unknown)").is_err() {
            return "unknown".to_string();
        }
        match self.read_deadline(deadline) {
            Ok(expr) => format!("{expr:?}"),
            Err(_) => "unknown".to_string(),
        }
    }

    pub fn get_values(
        &mut self,
        vars: &[String],
        deadline: Instant,
    ) -> Result<BTreeMap<String, SExpr>, SmtError> {
        if vars.is_empty() {
            return Ok(BTreeMap::new());
        }
        let cmd = format!("(get-value ({}))", vars.join(" "));
        self.send(&cmd)?;
        let resp = self.read_deadline(deadline)?;
        extract_value_bindings(&resp)
    }

    fn read_deadline(&mut self, deadline: Instant) -> Result<SExpr, SmtError> {
        let now = Instant::now();
        if now >= deadline {
            self.terminate_child();
            return Err(SmtError::SolverTimeout(self.timeout_ms));
        }
        let wait = deadline.saturating_duration_since(now);
        match self.rx.recv_timeout(wait) {
            Ok(res) => res,
            Err(RecvTimeoutError::Timeout) => {
                self.terminate_child();
                Err(SmtError::SolverTimeout(self.timeout_ms))
            }
            Err(RecvTimeoutError::Disconnected) => Err(SmtError::SolverProtocol(
                "Z3 stdout reader disconnected unexpectedly".to_string(),
            )),
        }
    }

    fn terminate_child(&mut self) {
        let _ = self.stdin.write_all(b"(exit)\n");
        let _ = self.stdin.flush();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Z3Process {
    fn drop(&mut self) {
        self.terminate_child();
    }
}

pub fn remaining_ms(deadline: Instant, total_timeout_ms: u64) -> Result<u64, SmtError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(SmtError::SolverTimeout(total_timeout_ms));
    }
    let ms = deadline.saturating_duration_since(now).as_millis();
    Ok(u64::try_from(ms.max(1)).unwrap_or(u64::MAX))
}
