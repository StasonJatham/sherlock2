use crate::{
    probe::Verdict,
    result_cache::{Cache, Entry},
    search::Search,
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Query, Request, State, rejection::QueryRejection},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{MethodFilter, get, on},
};
use serde::Deserialize;
use serde_json::json;
use std::{future::IntoFuture, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Mutex, oneshot},
};

const MAX_MEMO_BYTES: usize = 512 * 1024;

struct App {
    search: Search,
    cache: Cache,
    state: Mutex<ApiState>,
}

#[derive(Default)]
struct ApiState {
    job: Option<Job>,
    memo: Option<([u8; 16], Bytes)>,
}

struct Job {
    username: String,
    failed: bool,
}

#[derive(Deserialize)]
struct LookupQuery {
    username: String,
}

type AppState = State<Arc<App>>;

fn error(status: StatusCode, message: &'static str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn username(query: Result<Query<LookupQuery>, QueryRejection>) -> Option<String> {
    let name = query.ok()?.0.username;
    if name.contains("{?}") || crate::usernames(std::slice::from_ref(&name)).is_err() {
        return None;
    }
    Some(name)
}

fn running(username: &str) -> Response {
    (
        StatusCode::ACCEPTED,
        [(header::RETRY_AFTER, "1")],
        Json(json!({ "username": username, "status": "running" })),
    )
        .into_response()
}

fn completed(app: &App, state: &mut ApiState, username: &str) -> anyhow::Result<Option<Response>> {
    let Some(hit) = app.cache.entry(username).read()? else {
        return Ok(None);
    };
    let response =
        |bytes: Bytes| ([(header::CONTENT_TYPE, "application/json")], bytes).into_response();
    if let Some(generation) = hit.generation
        && let Some((cached_generation, bytes)) = &state.memo
        && generation == *cached_generation
    {
        return Ok(Some(response(bytes.clone())));
    }
    let generation = hit.generation;
    let mut results = Vec::new();
    Entry::visit(hit, |finding| {
        if finding.verdict == Verdict::Found {
            results.push(json!({ "site": finding.site, "url": finding.url }));
        }
        Ok(())
    })?;
    let bytes = Bytes::from(serde_json::to_vec(&json!({
        "username": username, "status": "complete", "results": results
    }))?);
    state.memo = generation
        .filter(|_| bytes.len() <= MAX_MEMO_BYTES)
        .map(|generation| (generation, bytes.clone()));
    Ok(Some(response(bytes)))
}

async fn start(
    State(app): AppState,
    query: Result<Query<LookupQuery>, QueryRejection>,
) -> Response {
    let Some(username) = username(query) else {
        return error(StatusCode::BAD_REQUEST, "supply one valid username");
    };
    let mut state = app.state.lock().await;
    match completed(&app, &mut state, &username) {
        Ok(Some(response)) => return response,
        Err(_) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not read result cache",
            );
        }
        Ok(None) => {}
    }
    if let Some(active) = state.job.as_ref().filter(|job| !job.failed) {
        return if active.username == username {
            running(&username)
        } else {
            error(StatusCode::TOO_MANY_REQUESTS, "another lookup is running")
        };
    }
    state.job = Some(Job {
        username: username.clone(),
        failed: false,
    });
    drop(state);
    let response = running(&username);
    tokio::spawn(async move {
        let result = app
            .search
            .run(&username, Some(&app.cache), true, |_, _| {}, |_| Ok(()))
            .await;
        let mut state = app.state.lock().await;
        if let Err(error) = result {
            eprintln!("HTTP lookup failed: {error:#}");
            state.job = Some(Job {
                username,
                failed: true,
            });
        } else {
            state.job = None;
        }
    });
    response
}

async fn result(
    State(app): AppState,
    query: Result<Query<LookupQuery>, QueryRejection>,
) -> Response {
    let Some(username) = username(query) else {
        return error(StatusCode::BAD_REQUEST, "supply one valid username");
    };
    let mut state = app.state.lock().await;
    match completed(&app, &mut state, &username) {
        Ok(Some(response)) => response,
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not read result cache",
        ),
        Ok(None) => match state.job.as_ref().filter(|job| job.username == username) {
            Some(job) if job.failed => error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "lookup failed; retry start",
            ),
            Some(_) => running(&username),
            None => (
                StatusCode::NOT_FOUND,
                Json(json!({ "username": username, "status": "missing" })),
            )
                .into_response(),
        },
    }
}

async fn local_request(request: Request, next: Next) -> Response {
    let headers = request.headers();
    let local_host = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .and_then(|host| host.parse::<axum::http::uri::Authority>().ok())
        .is_some_and(|authority| matches!(authority.host(), "localhost" | "127.0.0.1"));
    if !local_host
        || headers.contains_key(header::ORIGIN)
        || headers
            .get("sec-fetch-site")
            .is_some_and(|site| site != "same-origin" && site != "none")
    {
        return error(
            StatusCode::FORBIDDEN,
            "only local same-origin requests are accepted",
        );
    }
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

pub(crate) async fn serve(port: u16, search: Search, cache: Cache) -> anyhow::Result<()> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    let app = Router::new()
        .route("/start", on(MethodFilter::GET, start))
        .route("/result", get(result))
        .route(
            "/openapi.json",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/json")],
                    include_str!("../docs/openapi.json"),
                )
            }),
        )
        .with_state(Arc::new(App {
            search,
            cache,
            state: Mutex::new(ApiState::default()),
        }))
        .layer(middleware::from_fn(local_request));
    eprintln!(
        "Sherlock HTTP listening on http://{}",
        listener.local_addr()?
    );
    let (shutdown, notification) = oneshot::channel();
    let server = axum::serve(listener, app).with_graceful_shutdown(async {
        let _ = notification.await;
    });
    let mut server = std::pin::pin!(server.into_future());
    tokio::select! {
        result = &mut server => result?,
        signal = shutdown_signal() => {
            signal?;
            let _ = shutdown.send(());
            if let Ok(result) = tokio::time::timeout(Duration::from_secs(3), server).await {
                result?;
            }
        }
    }
    Ok(())
}

async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}
