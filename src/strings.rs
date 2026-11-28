
use std::fmt::Display;
use std::path::Path;
 
// Program names: never translate these.
pub const SHA512SUM: &str = "sha512sum";
pub const OPENSSL: &str = "openssl";
pub const CURL: &str = "curl";
 
/// What `lyra --check` looks for. openssl and curl are for timestamping.
pub const REQUIRED_PROGRAMS: &[&str] = &[SHA512SUM, OPENSSL, CURL];
 
// Messages: translate these.
pub const USAGE: &str = "usage: lyra <command> [args...]\n       lyra --check";
pub const NO_HOME: &str = "HOME is not set";
 
pub fn session_started(dir: &Path) -> String {
    format!("[lyra] session {}", dir.display())
}
pub fn session_ended(summary: impl Display) -> String {
    format!("[lyra] {summary}")
}
pub fn summary(status: impl Display, elapsed: impl std::fmt::Debug) -> String {
    format!("{status} after {elapsed:.1?}")
}
pub fn bad_config_line(line: &str) -> String {
    format!("bad config line: {line}")
}
pub fn program_failed(name: &str) -> String {
    format!("{name} failed")
}
pub fn program_status(name: &str, found: bool) -> String {
    let state = if found { "ok" } else { "MISSING" };
    format!("{state:8}{name}")
}
pub fn exit_code(code: u32) -> String {
    format!("exit code {code}")
}