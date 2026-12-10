//! The terminal: reading a secret without echo, and measuring the screen.
#![allow(unsafe_code)]

use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;

/// Read a line from the controlling terminal with echo off. Fails when there is no terminal,
/// which is the case under an agent's shell tool: the secret has to come from a person.
#[cfg(unix)]
pub fn prompt_secret(prompt: &str) -> io::Result<String> {
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let fd = tty.as_raw_fd();

    // SAFETY: termios calls on a file descriptor we just opened and own; the struct is fully
    // initialised by tcgetattr before use, and the original settings are restored below.
    let original = unsafe {
        let mut t = std::mem::zeroed::<libc::termios>();
        if libc::tcgetattr(fd, &mut t) != 0 {
            return Err(io::Error::last_os_error());
        }
        t
    };
    let mut quiet = original;
    quiet.c_lflag &= !libc::ECHO;
    // SAFETY: as above.
    unsafe {
        libc::tcsetattr(fd, libc::TCSANOW, &quiet);
    }
    // Echo is off before the prompt shows, so nothing typed or pasted at the prompt is echoed.
    let shown = write!(tty, "{prompt}").and_then(|()| tty.flush());
    if let Err(e) = shown {
        // SAFETY: restoring the settings we read.
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &original);
        }
        return Err(e);
    }
    let mut line = String::new();
    let read = BufReader::new(&tty).read_line(&mut line);
    // SAFETY: restoring the settings we read.
    unsafe {
        libc::tcsetattr(fd, libc::TCSANOW, &original);
    }
    let _ = writeln!(tty);
    read?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

/// Without a Unix terminal there is no echo to turn off: read the line as it comes.
#[cfg(not(unix))]
pub fn prompt_secret(prompt: &str) -> io::Result<String> {
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    write!(tty, "{prompt}")?;
    tty.flush()?;
    let mut line = String::new();
    BufReader::new(&tty).read_line(&mut line)?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

/// Ask a question on the controlling terminal and read the answer, echoed. Fails when there is
/// no terminal, as under an agent's shell tool: the answer has to come from a person. End of
/// input (Ctrl-D, or nothing to read) is an error too, never an empty answer: where Enter means
/// yes, closing the input must not.
pub fn ask(question: &str) -> io::Result<String> {
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    write!(tty, "{question}")?;
    tty.flush()?;
    let mut line = String::new();
    if BufReader::new(&tty).read_line(&mut line)? == 0 {
        let _ = writeln!(tty);
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no answer"));
    }
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

/// Is there a person at a terminal?
pub fn has_tty() -> bool {
    OpenOptions::new().read(true).write(true).open("/dev/tty").is_ok()
}

/// Columns on the terminal attached to stdout, else `$COLUMNS`, else 80. Never below 40.
pub fn width() -> usize {
    // SAFETY: TIOCGWINSZ writes a winsize struct we own into the buffer we pass.
    #[cfg(unix)]
    let from_tty = unsafe {
        let mut size = std::mem::zeroed::<libc::winsize>();
        (libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) == 0 && size.ws_col > 0).then_some(size.ws_col as usize)
    };
    #[cfg(not(unix))]
    let from_tty: Option<usize> = None;
    let from_env = std::env::var("COLUMNS").ok().and_then(|c| c.parse().ok());
    from_tty.or(from_env).unwrap_or(80).clamp(40, 200)
}
