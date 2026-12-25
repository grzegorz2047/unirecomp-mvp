pub mod bundle;
pub mod http;

pub use bundle::{build_review_bundle, ReviewBundle};
pub use http::request_local_ai_review;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn http_client_handles_content_length_and_chunked() {
        for use_chunked in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let handle = thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf);
                let json = r#"{"choices":[{"message":{"content":"Looks good; implement FIFO_A ring buffer."}}]}"#;
                let resp = if use_chunked {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{json}\r\n0\r\n\r\n",
                        json.len()
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                        json.len()
                    )
                };
                sock.write_all(resp.as_bytes()).unwrap();
            });

            let url = format!("http://127.0.0.1:{port}/v1/chat/completions");
            let reply = request_local_ai_review(&url, "mock-model", None, "review me").unwrap();
            assert_eq!(reply, "Looks good; implement FIFO_A ring buffer.");
            handle.join().unwrap();
        }
    }
}
