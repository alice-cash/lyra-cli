use std::env;
use std::ffi::OsString;
use std::io::{self, Read, Write};

use portable_pty::{native_pty_system, CommandBuilder, PtySize};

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