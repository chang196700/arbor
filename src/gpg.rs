//! Local GnuPG invocations use stdio for OpenPGP packets. Pinentry needs a
//! separate route to the invoking terminal, even with --batch --no-tty.
use rustix::{
    process::getpgrp,
    termios::{tcgetpgrp, ttyname},
};
use std::{
    ffi::OsString,
    io,
    os::{fd::AsFd, unix::ffi::OsStringExt},
    path::Path,
    process::Command,
};

fn foreground_terminal(fd: impl AsFd) -> Option<OsString> {
    // Avoid directing prompts to another session or a background job.
    if tcgetpgrp(&fd).ok()? != getpgrp() {
        return None;
    }
    let name = ttyname(fd, Vec::new()).ok()?;
    // An agent in a separate session cannot use the caller's /dev/tty alias.
    if name.as_bytes() == b"/dev/tty" {
        return None;
    }
    Some(OsString::from_vec(name.into_bytes()))
}

pub(crate) fn command(home: Option<&Path>) -> Command {
    let mut cmd = Command::new("gpg");
    cmd.args(["--no-options", "--batch", "--no-tty"]);
    if let Some(home) = home {
        cmd.arg("--homedir").arg(home);
    }
    // Resolve before replacing the child's stdin/stdout. A real foreground
    // terminal wins over a stale GPG_TTY, e.g. after switching terminal tabs.
    // With no terminal, leave explicit GPG_TTY and graphical pinentry alone.
    if let Some(tty) = foreground_terminal(io::stdin())
        .or_else(|| foreground_terminal(io::stderr()))
        .or_else(|| foreground_terminal(io::stdout()))
    {
        cmd.env("GPG_TTY", tty);
    }
    cmd
}
