use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
 
/// Writes an asciicast v2 file, one event per line, as things happen.
pub struct Recorder {
    file: Option<File>, // None once finished
    start: Instant,
    partial: Vec<u8>, // start of a UTF-8 character split across reads
    error: Option<io::Error>,
}
 
impl Recorder {
    pub fn create(path: &Path, cols: u16, rows: u16) -> io::Result<Recorder> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        writeln!(
            file,
            r#"{{"version":2,"width":{cols},"height":{rows},"timestamp":{now}}}"#
        )?;
        Ok(Recorder {
            file: Some(file),
            start: Instant::now(),
            partial: Vec::new(),
            error: None,
        })
    }
 
    pub fn output(&mut self, bytes: &[u8]) {
        self.partial.extend_from_slice(bytes);
        let keep = incomplete_tail(&self.partial);
        let rest = self.partial.split_off(self.partial.len() - keep);
        let ready = std::mem::replace(&mut self.partial, rest);
        if !ready.is_empty() {
            self.event("o", &String::from_utf8_lossy(&ready));
        }
    }
 
    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.event("r", &format!("{cols}x{rows}"));
    }
 
    /// Flushes any leftover bytes, syncs to disk and closes the file.
    /// Returns the first error hit while recording, if any.
    pub fn finish(&mut self) -> io::Result<()> {
        if !self.partial.is_empty() {
            let tail = std::mem::take(&mut self.partial);
            self.event("o", &String::from_utf8_lossy(&tail));
        }
        if let Some(file) = self.file.take() {
            file.sync_all()?;
        }
        match self.error.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
 
    fn event(&mut self, code: &str, data: &str) {
        let Some(file) = self.file.as_mut() else { return };
        let ms = self.start.elapsed().as_millis();
        let line = format!(
            "[{}.{:03}, \"{code}\", \"{}\"]\n",
            ms / 1000, // v2 times count from the start of the session
            ms % 1000,
            escape(data)
        );
        // A full disk must not kill the live session: remember and report later.
        if let Err(e) = file.write_all(line.as_bytes()) {
            self.error.get_or_insert(e);
        }
    }
}
 
/// How many bytes at the end are an unfinished UTF-8 character.
fn incomplete_tail(bytes: &[u8]) -> usize {
    for back in 1..=bytes.len().min(3) {
        let tail = &bytes[bytes.len() - back..];
        if let Err(e) = std::str::from_utf8(tail) {
            if e.valid_up_to() == 0 && e.error_len().is_none() {
                return back;
            }
        }
    }
    0
}
 
/// Escapes text for use inside a JSON string.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
 