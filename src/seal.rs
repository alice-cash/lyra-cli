use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;
 
use crate::strings;
 
/// Writes truth/end-of-session.sha512, covering the files in the session folder.
/// The output is `sha512sum` format, so anyone can check it without lyra.
pub fn seal(session_dir: &Path) -> io::Result<()> {
    let mut names = Vec::new();
    for entry in fs::read_dir(session_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            names.push(entry.file_name());
        }
    }
    names.sort();
 
    let output = Command::new(strings::SHA512SUM)
        .arg("--")
        .args(&names)
        .current_dir(session_dir) // keeps the paths in the manifest relative
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(strings::program_failed(strings::SHA512SUM)));
    }
    fs::write(session_dir.join("truth/end-of-session.sha512"), output.stdout)
}
 