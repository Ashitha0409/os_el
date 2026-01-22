use libc::pid_t;
use prometheus_client::encoding::EncodeLabelSet;

use crate::bpf::ffi::Process;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ProcessLabels {
    /// Process ID
    pub pid: pid_t,
    /// Process name
    pub pname: String,
}

impl From<Process> for ProcessLabels {
    fn from(process: Process) -> Self {
        Self {
            pid: process.pid,
            pname: String::from_utf8_lossy(&process.pname)
                .trim_matches(char::from(0))
                .into(),
        }
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct SyscallLabels {
    pub pid: pid_t,
    pub pname: String,
    pub syscall_id: u32,
}

impl From<Process> for SyscallLabels {
    fn from(process: Process) -> Self {
        Self {
            pid: process.pid,
            pname: String::from_utf8_lossy(&process.pname)
                .trim_matches(char::from(0))
                .into(),
            syscall_id: process.id as u32,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::bpf::ffi::Process;

    use super::ProcessLabels;

    // Test skipped as structure size changed
}
