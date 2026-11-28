use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Session {
    pub dir: PathBuf,
}

impl Session {
    /// Creates <log_dir>/sessions/<id>/truth, readable only by you.
    pub fn create(log_dir: &Path) -> io::Result<Session> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let id = format!("{}-{:09}-{}", now.as_secs(), now.subsec_nanos(), process::id());
        let dir = log_dir.join("sessions").join(id);

        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir.join("truth"))?;
        Ok(Session { dir })
    }

    /// Writes a new file, refusing to overwrite an existing one.
    pub fn write_new(&self, name: &str, contents: &str) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.dir.join(name))?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()
    }
}