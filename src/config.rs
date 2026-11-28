use std::{env, fs, io, path::PathBuf};
 
use crate::strings;
 
pub struct Config {
    pub log_dir: PathBuf,
}
 
fn home() -> io::Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, strings::NO_HOME))
}
 
impl Config {
    /// Reads ~/.config/lyra/config (or $LYRA_CONFIG). A missing file means defaults.
    pub fn load() -> io::Result<Config> {
        let home = home()?;
        let path = env::var_os("LYRA_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config/lyra/config"));
        let mut cfg = Config { log_dir: home.join(".local/share/lyra") };
 
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(cfg),
            Err(e) => return Err(e),
        };
 
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match line.split_once('=').map(|(k, v)| (k.trim(), v.trim())) {
                Some(("log_dir", v)) if !v.is_empty() => {
                    cfg.log_dir = match v.strip_prefix("~/") {
                        Some(rest) => home.join(rest),
                        None => PathBuf::from(v),
                    };
                }
                _ => {
                    let msg = strings::bad_config_line(line);
                    return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                }
            }
        }
        Ok(cfg)
    }
}
 