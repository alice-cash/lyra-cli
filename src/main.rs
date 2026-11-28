mod check;
mod config;
mod pty;
mod recorder;
mod seal;
mod session;
mod strings;
 
use std::env;
use std::io::{self, Write};
use std::process::exit;
use std::sync::{Arc, Mutex};
use std::time::Instant;
 
fn main() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let Some(program) = args.next() else {
        eprintln!("{}", strings::USAGE);
        exit(2);
    };
    if program == "--check" {
        exit(if check::run() { 0 } else { 1 });
    }
    let rest: Vec<_> = args.collect();
 
    let cfg = config::Config::load()?;
    let session = session::Session::create(&cfg.log_dir)?;
    session.write_new("command.txt", &format!("{program:?} {rest:?}\n"))?;
    eprintln!("{}", strings::session_started(&session.dir));
 
    let size = crossterm::terminal::size().unwrap_or((80, 24));
    let cast = session.dir.join("session.cast");
    let recorder = Arc::new(Mutex::new(recorder::Recorder::create(&cast, size.0, size.1)?));
 
    let clock = Instant::now();
    // No `?` yet: finish and seal the log even if running the command failed.
    let result = pty::run(&program, &rest, size, &recorder);
    let code = *result.as_ref().unwrap_or(&1);
    let saved = recorder.lock().unwrap().finish();
 
    let summary = strings::summary(strings::exit_code(code), clock.elapsed());
    session.write_new("exit.txt", &format!("{summary}\n"))?;
    seal::seal(&session.dir)?;
 
    // eprintln! would panic if the terminal has gone away.
    let _ = writeln!(io::stderr(), "{}", strings::session_ended(&summary));
    saved?;
    result?;
    exit(code as i32);
}
 