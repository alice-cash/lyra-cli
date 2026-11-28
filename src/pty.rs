use std::env;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Read, Write};


use portable_pty::{native_pty_system, CommandBuilder, PtySize};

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

/// Runs a command inside a pseudo-terminal and returns its exit code.
pub fn run(program: &OsString, args: &[OsString]) -> io::Result<u32> {
    let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
    let size = PtySize { rows, cols, pixel_width: 0, pixel_height: 0 };
    let pair = native_pty_system().openpty(size).map_err(io::Error::other)?;

    let mut cmd = CommandBuilder::new(program);
    cmd.args(args);
    cmd.cwd(env::current_dir()?); // otherwise it may not start where you are

    let mut child = pair.slave.spawn_command(cmd).map_err(io::Error::other)?;
    drop(pair.slave); // so reading can end when the child exits

    let mut reader = pair.master.try_clone_reader().map_err(io::Error::other)?;

    let mut writer = pair.master.take_writer().map_err(io::Error::other)?;

    // Only a real terminal has a raw mode (not a pipe).
    let _raw = if io::stdin().is_terminal() {
        Some(RawMode::enable()?)
    } else {
        None
    };

    // Keyboard -> PTY, on its own thread so output keeps flowing.
    std::thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = [0u8; 1024];
        while let Ok(n) = stdin.read(&mut buf) {
            if n == 0 || writer.write_all(&buf[..n]).is_err() || writer.flush().is_err() {
                break;
            }
        }
    });

    // Window size -> PTY: check a few times a second.
    let master = pair.master; // the resize thread now owns it
    std::thread::spawn(move || {
        let mut last = (cols, rows);
        loop {
            std::thread::sleep(std::time::Duration::from_millis(250));
            let Ok((cols, rows)) = crossterm::terminal::size() else {
                continue;
            };
            if (cols, rows) != last {
                last = (cols, rows);
                let size = PtySize { rows, cols, pixel_width: 0, pixel_height: 0 };
                let _ = master.resize(size);
            }
        }
    });

    let mut stdout = io::stdout();
    let mut buf = [0u8; 4096];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        stdout.write_all(&buf[..n])?; // later: also record &buf[..n]
        stdout.flush()?;
    }

    Ok(child.wait()?.exit_code())
}