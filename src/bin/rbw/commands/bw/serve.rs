// `bw serve`: each request is a command line. A page in a browser could send
// requests too, so those with an Origin or an unknown Host are refused.

use axum::extract::{FromRequest as _, Multipart, Query, Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::IntoResponse as _;
use serde_json::{json, Value};

use super::args::{self, Line};
use super::store::Store;
use super::{error_json, fail, open, run_with, success_json, Response};

const JSON_LIMIT: usize = 1 << 20;

struct Server {
    // None allows every Host
    hosts: Option<Vec<String>>,
    protect_origin: bool,
    // commands run one at a time, as they share this and the stored state
    session: std::sync::Mutex<Option<String>>,
}

pub fn run(line: &Line, session: Option<String>) -> anyhow::Result<Response> {
    let port = line
        .value("port")
        .and_then(|port| port.parse().ok())
        .filter(|port| *port != 0)
        .unwrap_or(8087);
    let host = line.value("hostname").filter(|h| !h.is_empty());
    let host = host.unwrap_or("localhost");
    let server = std::sync::Arc::new(Server {
        hosts: (host != "all").then(|| allowed_hosts(host, port)),
        protect_origin: !line.flag("disable-origin-protection"),
        session: std::sync::Mutex::new(session),
    });
    let app = axum::Router::new()
        .fallback(handle)
        .layer(axum::extract::DefaultBodyLimit::disable())
        .with_state(server);
    if host.starts_with("fd+") {
        return Err(super::unsupported("bw serve --hostname fd+..."));
    }
    let served = tokio::runtime::Runtime::new()?.block_on(async {
        if let Some(path) = host.strip_prefix("unix://") {
            let listener = tokio::net::UnixListener::bind(path)?;
            return axum::serve(listener, app).await;
        }
        let address = if host == "all" { "::" } else { host };
        let listener = tokio::net::TcpListener::bind((address, port)).await?;
        axum::serve(listener, app).await
    });
    served.map_err(|e| {
        let place = if host.starts_with("unix://") {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        fail(&format!("Cannot serve on {place}: {e}"))
    })?;
    Ok(Response::Nothing)
}

fn allowed_hosts(host: &str, port: u16) -> Vec<String> {
    let names = ["localhost", "127.0.0.1", "[::1]", host];
    let mut hosts: Vec<String> =
        names.iter().map(|name| format!("{name}:{port}")).collect();
    if port == 80 || port == 443 {
        hosts.extend(names.map(str::to_string));
    }
    hosts.iter().map(|host| host.to_lowercase()).collect()
}

impl Server {
    fn allows(&self, headers: &HeaderMap) -> bool {
        if !self.protect_origin {
            return true;
        }
        let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
        let host = host.unwrap_or_default().to_lowercase();
        let known = self
            .hosts
            .as_ref()
            .is_none_or(|hosts| hosts.contains(&host));
        known && !headers.contains_key(header::ORIGIN)
    }
}

async fn handle(
    State(server): State<std::sync::Arc<Server>>,
    Query(mut query): Query<Vec<(String, String)>>,
    request: Request,
) -> axum::response::Response {
    if !server.allows(request.headers()) {
        return refuse(StatusCode::FORBIDDEN);
    }
    // a request may not name a file on this computer
    query.retain(|(name, _)| !name.eq_ignore_ascii_case("file"));
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let mut segments = vec![];
    for segment in path.split('/').filter(|segment| !segment.is_empty()) {
        match urlencoding::decode(segment) {
            Ok(segment) => segments.push(segment),
            Err(_) => return refuse(StatusCode::BAD_REQUEST),
        }
    }
    let path: Vec<&str> = segments.iter().map(AsRef::as_ref).collect();
    if method == Method::POST && path == ["attachment"] {
        let upload = match upload(request).await {
            Ok(upload) => upload,
            Err(e) => return answer(Err(e)),
        };
        let line = args::from_request(&["create"], vec![], &query);
        return server.answer(line, Some(upload)).await;
    }
    let body = match json_body(request).await {
        Ok(body) => body,
        Err(status) => return refuse(status),
    };
    if is_file_send(&method, &path, &body) {
        return answer(Err(fail(
            "Creating a file-based Send is unsupported through the `serve` \
             command at this time.",
        )));
    }
    let Some((command, args)) = route(&method, &path, body) else {
        return refuse(StatusCode::NOT_FOUND);
    };
    // the password comes only in the body
    let query = if command == ["unlock"] { vec![] } else { query };
    server
        .answer(args::from_request(&command, args, &query), None)
        .await
}

fn refuse(status: StatusCode) -> axum::response::Response {
    let reason = status.canonical_reason().unwrap_or_default();
    (status, reason).into_response()
}

// it would name a file on this computer
fn is_file_send(method: &Method, path: &[&str], body: &Value) -> bool {
    method == Method::POST && path == ["object", "send"] && body["type"] == 1
}

fn route(
    method: &Method,
    path: &[&str],
    mut body: Value,
) -> Option<(Vec<&'static str>, Vec<String>)> {
    let encode = |body: &Value| rbw::base64::encode(body.to_string());
    let args = |args: &[&str]| -> Vec<String> {
        args.iter().map(|arg| (*arg).to_string()).collect()
    };
    Some(match (method.as_str(), path) {
        ("GET", ["generate"]) => (vec!["generate"], vec![]),
        ("GET", ["status"]) => (vec!["status"], vec![]),
        ("GET", ["send", "list"] | ["list", "object", "send"]) => {
            (vec!["send", "list"], vec![])
        }
        ("GET", ["list", "object", object]) => {
            (vec!["list"], args(&[object]))
        }
        ("POST", ["sync"]) => (vec!["sync"], vec![]),
        ("POST", ["lock"]) => (vec!["lock"], vec![]),
        ("POST", ["unlock"]) => {
            let password = body["password"].as_str().unwrap_or_default();
            (vec!["unlock"], args(&[password]))
        }
        ("POST", ["confirm", object, id]) => {
            (vec!["confirm"], args(&[object, id]))
        }
        ("POST", ["restore", object, id]) => {
            (vec!["restore"], args(&[object, id]))
        }
        ("POST", ["archive", object, id]) => {
            (vec!["archive"], args(&[object, id]))
        }
        ("POST", ["move", id, organization]) => {
            (vec!["move"], args(&[id, organization, &encode(&body)]))
        }
        ("POST", ["send", id, "remove-password"]) => {
            (vec!["send", "remove-password"], args(&[id]))
        }
        ("POST", ["object", "send"]) => {
            (vec!["send", "create"], vec![encode(&body)])
        }
        ("POST", ["object", object]) => {
            (vec!["create"], args(&[object, &encode(&body)]))
        }
        ("PUT", ["object", "send", id]) => {
            if body.is_object() {
                body["id"] = (*id).into();
            }
            (vec!["send", "edit"], vec![encode(&body)])
        }
        ("PUT", ["object", object, id]) => {
            (vec!["edit"], args(&[object, id, &encode(&body)]))
        }
        ("GET", ["object", "send", id]) => (vec!["send", "get"], args(&[id])),
        ("GET", ["object", object, id]) => (vec!["get"], args(&[object, id])),
        ("DELETE", ["object", "send", id]) => {
            (vec!["send", "delete"], args(&[id]))
        }
        ("DELETE", ["object", object, id]) => {
            (vec!["delete"], args(&[object, id]))
        }
        _ => return None,
    })
}

// a page can send other types of content without asking first
async fn json_body(request: Request) -> Result<Value, StatusCode> {
    let is_json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|content_type| content_type.to_str().ok())
        .is_some_and(|content_type| {
            content_type.to_lowercase().starts_with("application/json")
        });
    if !is_json {
        return Ok(json!({}));
    }
    let body = axum::body::to_bytes(request.into_body(), JSON_LIMIT)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(&body)
        .ok()
        .filter(|body: &Value| body.is_object() || body.is_array())
        .ok_or(StatusCode::BAD_REQUEST)
}

async fn upload(request: Request) -> anyhow::Result<(String, Vec<u8>)> {
    let mut parts = Multipart::from_request(request, &()).await?;
    while let Some(part) = parts.next_field().await? {
        if part.name() == Some("file") {
            let name = part.file_name().unwrap_or_default().to_string();
            if name.trim().is_empty() {
                return Err(fail("File name not provided."));
            }
            return Ok((name, part.bytes().await?.to_vec()));
        }
    }
    Err(fail("File not provided."))
}

impl Server {
    async fn answer(
        self: std::sync::Arc<Self>,
        mut line: Line,
        upload: Option<(String, Vec<u8>)>,
    ) -> axum::response::Response {
        // files go to whoever asked, not to a path
        line.set("output", "");
        line.set("raw", "");
        line.set("nointeraction", "");
        // the HTTP client cannot block in an async task
        let result =
            tokio::task::spawn_blocking(move || self.run(&line, upload))
                .await
                .unwrap_or_else(|e| Err(e.into()));
        answer(result)
    }

    fn run(
        &self,
        line: &Line,
        upload: Option<(String, Vec<u8>)>,
    ) -> anyhow::Result<Response> {
        // a command that panicked did not change the session
        let mut session = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((name, file)) = upload {
            let mut vault = open(line, Store::load(session.clone())?)?;
            let item = super::required(line, "itemid")?.to_lowercase();
            return Ok(Response::Json(
                vault.create_attachment(&item, &name, &file)?,
            ));
        }
        let response = run_with(line, session.clone())?;
        if let (["unlock"], Response::Message { raw: Some(key), .. }) =
            (line.command.as_slice(), &response)
        {
            *session = Some(key.clone());
        }
        drop(session);
        Ok(response)
    }
}

fn answer(result: anyhow::Result<Response>) -> axum::response::Response {
    match result {
        Ok(Response::File { name, content }) => {
            let headers = [
                (header::CONTENT_TYPE, "application/octet-stream".into()),
                (header::CONTENT_DISPOSITION, disposition(&name)),
            ];
            (headers, content).into_response()
        }
        Ok(response) => axum::Json(success_json(response)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, axum::Json(error_json(&e)))
            .into_response(),
    }
}

fn disposition(name: &str) -> String {
    let plain: String = name
        .chars()
        .map(|c| match c {
            '"' | '\\' | '%' => '?',
            ' '..='~' => c,
            _ => '?',
        })
        .collect();
    if plain == name {
        return format!("attachment; filename=\"{name}\"");
    }
    let encoded = urlencoding::encode(name);
    format!("attachment; filename=\"{plain}\"; filename*=UTF-8''{encoded}")
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn refuses_pages_and_other_hosts() {
        let server = |host: &str, protect_origin| Server {
            hosts: (host != "all").then(|| allowed_hosts(host, 8087)),
            protect_origin,
            session: std::sync::Mutex::new(None),
        };
        let headers = |host: &str, origin: Option<&str>| {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, host.parse().unwrap());
            if let Some(origin) = origin {
                headers.insert(header::ORIGIN, origin.parse().unwrap());
            }
            headers
        };
        let local = server("localhost", true);
        assert!(local.allows(&headers("LocalHost:8087", None)));
        assert!(local.allows(&headers("127.0.0.1:8087", None)));
        assert!(!local.allows(&headers("evil.com:8087", None)));
        assert!(!local.allows(&headers("localhost:8088", None)));
        assert!(!local.allows(&headers("localhost:8087", Some("null"))));
        assert!(!local.allows(&HeaderMap::new()));
        let all = server("all", true);
        assert!(all.allows(&headers("any", None)));
        assert!(!all.allows(&headers("any", Some("https://evil.com"))));
        let open = server("localhost", false);
        assert!(open.allows(&headers("any", Some("https://a.com"))));
    }

    #[test]
    fn every_route_is_a_command() {
        let of = |method: Method, path: &str, body: Value| {
            let path: Vec<&str> = path.split('/').collect();
            let (command, args) = route(&method, &path, body)?;
            args::from_request(&command, args.clone(), &[]);
            Some((command.join(" "), args))
        };
        let (command, args) =
            of(Method::PUT, "object/send/1", json!({"a": 1})).unwrap();
        assert_eq!(command, "send edit");
        let body = rbw::base64::decode(&args[0]).unwrap();
        assert_eq!(body, br#"{"a":1,"id":"1"}"#);
        for (method, path, command) in [
            (Method::GET, "list/object/items", "list"),
            (Method::GET, "object/item/1", "get"),
            (Method::POST, "object/folder", "create"),
            (Method::DELETE, "object/send/1", "send delete"),
            (Method::POST, "move/1/2", "move"),
            (Method::POST, "confirm/org-member/1", "confirm"),
            (Method::GET, "status", "status"),
        ] {
            assert_eq!(of(method, path, json!({})).unwrap().0, command);
        }
        assert!(of(Method::GET, "lock", json!({})).is_none());
        assert!(of(Method::POST, "export", json!({})).is_none());
    }

    #[test]
    fn a_request_cannot_name_a_file() {
        let server = std::sync::Arc::new(Server {
            hosts: Some(allowed_hosts("localhost", 8087)),
            protect_origin: true,
            session: std::sync::Mutex::new(None),
        });
        let post = |uri: &str, body: &str| {
            let uri: axum::http::Uri = uri.parse().unwrap();
            let request = Request::post(uri.clone())
                .header(header::HOST, "localhost:8087")
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap();
            let query = Query::try_from_uri(&uri).unwrap();
            let response =
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    let response =
                        handle(State(server.clone()), query, request).await;
                    axum::body::to_bytes(response.into_body(), JSON_LIMIT)
                        .await
                        .unwrap()
                });
            String::from_utf8(response.to_vec()).unwrap()
        };
        let send = r#"{"type":1,"file":{"fileName":"/etc/hosts"}}"#;
        assert!(post("/object/send", send).contains("is unsupported"));
        let line = |query: &str| {
            let uri = format!("/object/attachment?{query}");
            post(&uri, "{}")
        };
        assert_eq!(line("FILE=/etc/hosts&itemid=1"), line("itemid=1"));
    }

    #[test]
    fn a_file_name_cannot_break_the_header() {
        assert_eq!(
            disposition("a b.txt"),
            "attachment; filename=\"a b.txt\""
        );
        assert_eq!(
            disposition("a\"\r\nX: ż"),
            "attachment; filename=\"a???X: ?\"; \
             filename*=UTF-8''a%22%0D%0AX%3A%20%C5%BC"
        );
    }
}
