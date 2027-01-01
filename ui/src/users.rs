//! `vorwatch-ui user ...`: the team is managed on the command line only. Passwords never go in arguments.

use crate::server::TEAM_FILE;
use crate::team::{Error, Role, Team};
use std::io::{BufRead, IsTerminal};
use std::path::PathBuf;

fn role(s: &str) -> Result<Role, String> {
    match s {
        "viewer" => Ok(Role::Viewer),
        "operator" => Ok(Role::Operator),
        "admin" => Ok(Role::Admin),
        _ => Err("--role is viewer, operator or admin".into()),
    }
}

fn password() -> Result<String, String> {
    let typed = std::io::stdin().is_terminal();
    let echo = |on: &str| {
        if typed && cfg!(unix) {
            let _ = std::process::Command::new("stty").arg(on).status();
        }
    };
    if typed {
        eprintln!("Password (12 or more characters):");
    }
    echo("-echo");
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line);
    echo("echo");
    read.map_err(|_| "cannot read the password")?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn explain(e: Error) -> String {
    match e {
        Error::BadName => "names use a-z, 0-9, dot, dash and underscore, up to 32".into(),
        Error::WeakPassword => "the password needs 12 or more characters".into(),
        Error::Exists => "that name exists".into(),
        Error::Unknown => "no such user".into(),
        Error::LastAdmin => "there must always be an active admin (the first user is one)".into(),
        Error::Store(s) => s,
        Error::Refused | Error::TooMany => "refused".into(),
    }
}

pub fn command(args: Vec<String>) -> Result<(), String> {
    let (mut words, mut data, mut wanted) = (Vec::new(), None, None);
    let mut it = args.into_iter();
    while let Some(x) = it.next() {
        match x.as_str() {
            "--data" => data = Some(PathBuf::from(it.next().ok_or("--data needs a value")?)),
            "--role" => wanted = Some(role(&it.next().ok_or("--role needs a value")?)?),
            _ => words.push(x),
        }
    }
    let dir = data
        .or_else(|| std::env::var_os("VORWATCH_DIR").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(|h| PathBuf::from(h).join(".vorwatch")))
        .ok_or("give the data folder with --data")?;
    let path = dir.join(TEAM_FILE);
    let mut team = Team::load(&path).map_err(explain)?;
    let t = crate::server::now();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["list"] => {
            for (name, role, disabled) in team.list() {
                println!("{name}\t{role:?}{}", if disabled { "\tdisabled" } else { "" });
            }
            return Ok(());
        }
        ["add", name] => {
            let role = wanted.ok_or("give --role")?;
            team.add(name, role, &password()?, t)
        }
        ["role", name] => team.set_role(name, wanted.ok_or("give --role")?, t),
        ["passwd", name] => team.set_password(name, &password()?, t),
        ["disable", name] => team.set_disabled(name, true, t),
        ["enable", name] => team.set_disabled(name, false, t),
        ["remove", name] => team.remove(name, t),
        _ => return Err("use: user add|role|passwd|disable|enable|remove NAME, or user list".into()),
    }
    .map_err(explain)?;
    team.save(&path).map_err(explain)?;
    println!("Saved {}", path.display());
    Ok(())
}
