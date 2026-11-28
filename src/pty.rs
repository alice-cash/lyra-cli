use std::env;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;
 
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, PtySize};
use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
use signal_hook::iterator::Signals;
 
use crate::recorder::Recorder;
 
/// Puts the terminal in raw mode, and restores it when dropped.
struct RawMode;
 
impl RawMode {
    fn enable() -> io::Result<RawMode> {
        crossterm::terminal::enable_raw_mode()?;
        Ok(RawMode)
    }
}
 
impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = crossterm::terminal::disable_raw_mode();
    }
}
 
fn pty_size(cols: u16, rows: u16) -> PtySize {
    PtySize { rows, cols, pixel_width: 0, pixel_height: 0 }
}
 
/// Runs a command inside a pseudo-terminal, recording its output.
pub fn run(
    program: &OsString,
    args: &[OsString],
    (cols, rows): (u16, u16),
    recorder: &Arc<Mutex<Recorder>>,
) -> io::Result<u32> {
    let pair = native_pty_system()
        .openpty(pty_size(cols, rows))
        .map_err(io::Error::other)?;
 
    let mut cmd = CommandBuilder::new(program);
    cmd.args(args);
    cmd.cwd(env::current_dir()?);
 
    // Catch signals from before the child exists, so none slips through.
    let mut signals = Signals::new([SIGHUP, SIGINT, SIGQUIT, SIGTERM])?;
 
    let mut child = pair.slave.spawn_command(cmd).map_err(io::Error::other)?;
    drop(pair.slave);
 
    // On a signal, hang up the child. The output loop then ends normally.
    let mut killer = child.clone_killer();
    std::thread::spawn(move || {
        for _ in signals.forever() {
            let _ = killer.kill();
        }
    });
 
    let mut reader = pair.master.try_clone_reader().map_err(io::Error::other)?;
    let mut writer = pair.master.take_writer().map_err(io::Error::other)?;
 
    let _raw = if io::stdin().is_terminal() {
        Some(RawMode::enable()?)
    } else {
        None
    };
 
    // Keyboard -> PTY
    std::thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = [0u8; 1024];
        while let Ok(n) = stdin.read(&mut buf) {
            if n == 0 || writer.write_all(&buf[..n]).is_err() || writer.flush().is_err() {
                break;
            }
        }
    });
 
    // Window size -> PTY and recording
    let master = pair.master;
    let resize_log = Arc::clone(recorder);
    std::thread::spawn(move || {
        let mut last = (cols, rows);
        loop {
            std::thread::sleep(Duration::from_millis(250));
            let Ok((cols, rows)) = crossterm::terminal::size() else {
                continue;
            };
            if (cols, rows) != last {
                last = (cols, rows);
                let _ = master.resize(pty_size(cols, rows));
                resize_log.lock().unwrap().resize(cols, rows);
            }
        }
    });
 
    // PTY -> screen and recording
    let mut stdout = io::stdout();
    let mut buf = [0u8; 4096];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        recorder.lock().unwrap().output(&buf[..n]); // record first
        // If our terminal is gone, carry on so the log still gets finished.
        let _ = stdout.write_all(&buf[..n]).and_then(|()| stdout.flush());
    }
 
    Ok(child.wait()?.exit_code())
}
 