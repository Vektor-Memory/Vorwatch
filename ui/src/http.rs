//! A very small HTTP/1.1 reader and writer with hard limits: head and body size, total read time and
//! number of open connections. One request per connection.

use crate::server::{App, Reply, Req};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_HEAD: usize = 8 * 1024;
// room for a long password or reason once form encoded
const MAX_BODY: usize = 8 * 1024;
const MAX_OPEN: usize = 64;
const READ_TIME: Duration = Duration::from_secs(5);

struct Request {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: String,
}

/// Err(status) to answer with, Err(0) to just close
fn read_request(stream: &mut TcpStream) -> Result<Request, u16> {
    let deadline = Instant::now() + READ_TIME;
    let mut data = Vec::new();
    let mut more = |data: &mut Vec<u8>| -> Result<(), u16> {
        let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or(0u16)?;
        stream.set_read_timeout(Some(left)).map_err(|_| 0u16)?;
        let mut chunk = [0u8; 1024];
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => Err(0),
            Ok(n) => {
                data.extend_from_slice(&chunk[..n]);
                Ok(())
            }
        }
    };
    let end = loop {
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if data.len() > MAX_HEAD {
            return Err(431);
        }
        more(&mut data)?;
    };
    if end > MAX_HEAD {
        return Err(431);
    }
    let head = std::str::from_utf8(&data[..end]).map_err(|_| 400u16)?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(url), Some(version), None) = (first.next(), first.next(), first.next(), first.next()) else {
        return Err(400);
    };
    if !version.starts_with("HTTP/1.") || !url.starts_with('/') {
        return Err(400);
    }
    let (method, url) = (method.to_string(), url.to_string());
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(400u16)?;
        if name.is_empty() || name.contains(|c: char| c.is_whitespace()) {
            return Err(400);
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    let named = |n: &str| headers.iter().filter(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1.clone()).collect::<Vec<_>>();
    let lengths = named("Content-Length");
    if !named("Transfer-Encoding").is_empty() || lengths.len() > 1 {
        return Err(400);
    }
    let length: usize = match lengths.first() {
        Some(v) => v.parse().map_err(|_| 400u16)?,
        None => 0,
    };
    if length > MAX_BODY {
        return Err(413);
    }
    while data.len() < end + 4 + length {
        more(&mut data)?;
    }
    let body = String::from_utf8_lossy(&data[end + 4..end + 4 + length]).into_owned();
    Ok(Request { method, url, headers, body })
}

fn write_reply(stream: &mut TcpStream, a: &Reply) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut head = format!("HTTP/1.1 {} -\r\nContent-Length: {}\r\nConnection: close\r\n", a.status, a.body.len());
    for (k, v) in &a.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(a.body.as_bytes()));
}

fn one(mut stream: TcpStream, app: &App) {
    match read_request(&mut stream) {
        Ok(r) => {
            let a = app.handle(&Req { method: &r.method, url: &r.url, headers: r.headers, body: &r.body });
            write_reply(&mut stream, &a);
        }
        Err(0) => {}
        Err(status) => write_reply(&mut stream, &Reply { status, headers: Vec::new(), body: String::new() }),
    }
}

pub fn serve(listener: TcpListener, app: Arc<App>) {
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_OPEN {
            open.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (app, count) = (app.clone(), open.clone());
        let started = std::thread::Builder::new().spawn(move || {
            one(stream, &app);
            count.fetch_sub(1, Ordering::SeqCst);
        });
        if started.is_err() {
            open.fetch_sub(1, Ordering::SeqCst);
        }
    }
}
