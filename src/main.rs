mod check;
mod config;
mod seal;
mod session;
mod strings;
mod pty;

use std::env;
use std::process::exit;
use std::time::Instant;
 
fn main() -> std::io::Result<()> {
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
 
    let clock = Instant::now();
    let code = pty::run(&program, &rest)?;
    let summary = strings::summary(strings::exit_code(code), clock.elapsed());

    session.write_new("exit.txt", &format!("{summary}\n"))?;
    seal::seal(&session.dir)?;
    eprintln!("{}", strings::session_ended(&summary));
    exit(code as i32);
}
 