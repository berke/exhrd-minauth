use std::convert::Infallible;
use serde::{Deserialize, Serialize};
use warp::{reject,Filter,Rejection,Reply};
use warp::http::{header,Uri,StatusCode,Response};

#[derive(Debug)]
struct Unauthorized;

impl reject::Reject for Unauthorized { }

fn login_html(uri:&str)->String {
    format!(r#"
<?xml version="1.0"?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" lang="en" xml:lang="en">
<head>
<title>E×H R&amp;D</title>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8"/>
</head>
<body>
<h1>Authentication required</h1>
<p>
<form action="/signin/authenticate" method="post">
  <label for="user">User</label>
  <input type="text" name="user">
  <label for="password">Password</label>
  <input type="password" name="password">
  <input type="submit" value="Send">
  <input type="hidden" name="uri" value="{}">
</form>
</body>
</html>
"#,
            uri)
}

#[tokio::main]
async fn main() {
    // GET /hello/warp => 200 OK with body "Hello, warp!"
    let verify =
        warp::path!("verify")
        .and(warp::header("X-Original-URI"))
        .and(warp::cookie::optional("X-Token"))
        .and_then(|original_uri:String,token:Option<String>|
        //.map(|header:String,token:String|
             async move {
                 println!("Got VERIFY request for {}",original_uri);
                 let ok =
                     match token {
                         Some(t) => t == "foobar",
                         _ => false
                     };
                 if ok {
                     Ok("WELCOME")
                 } else {
                     Err(reject::custom(Unauthorized))
                 }
             });

    #[derive(Debug,Serialize,Deserialize)]
    struct LoginRequest {
        uri:String
    }

    let login =
        warp::path!("login")
        .and(warp::query::<LoginRequest>())
        .map(|r:LoginRequest| {
            println!("Got LOGIN request, uri={}",r.uri);
            warp::http::Response::builder()
                .header("content-type","text/html; charset=utf-8")
                .body(login_html(&r.uri))
        });

    #[derive(Debug,Serialize,Deserialize)]
    struct AuthenticateRequest {
        user:String,
        password:String,
        uri:String
    }

    let authenticate =
        warp::path!("authenticate")
        .and(warp::body::form())
        .and_then(
            |r:AuthenticateRequest| async move {
                println!("AUTHENTICATE");
                let outcome =
                    if r.user == r.password {
                        true
                    } else {
                        false
                    };
                if outcome {
                    println!("Redirecting to {}...",r.uri);
                    if let Ok(uri) = r.uri.parse::<Uri>() {
                        let resp = Response::builder()
                            .status(StatusCode::FOUND)
                            .header(
                                header::LOCATION,
                                r.uri)
                            .header(
                                header::SET_COOKIE,
                                "X-Token=foobar; path=/")
                            .body("Whatever");
                        Ok(resp)
                            // warp::redirect(uri))
                    } else {
                        Err(reject::custom(Unauthorized))
                    }
                } else {
                    Err(reject::custom(Unauthorized))
                }
            });

    let routes_get =
        warp::get()
        .and(login);

    let routes_post =
        warp::post()
        .and(authenticate);

    let routes =
        verify
        .or(
            warp::path("signin")
                .and(
                    routes_get
                        .or(routes_post)))
        .recover(handle_rejection);

    warp::serve(routes)
        .run(([127, 0, 0, 1], 3030))
        .await;
}

async fn handle_rejection(err: Rejection) -> Result<impl Reply, Infallible> {
    let code;
    let message;

    if err.is_not_found() {
        code = StatusCode::NOT_FOUND;
        message = "NOT_FOUND";
    } else if let Some(Unauthorized) = err.find() {
        code = StatusCode::UNAUTHORIZED;
        message = "UNAUTHORIZED";
    } else if let Some(_) = err.find::<warp::reject::MethodNotAllowed>() {
        // We can handle a specific error, here METHOD_NOT_ALLOWED,
        // and render it however we want
        code = StatusCode::METHOD_NOT_ALLOWED;
        message = "METHOD_NOT_ALLOWED";
    } else if let Some(_) = err.find::<warp::reject::MethodNotAllowed>() {
        // We can handle a specific error, here METHOD_NOT_ALLOWED,
        // and render it however we want
        code = StatusCode::METHOD_NOT_ALLOWED;
        message = "METHOD_NOT_ALLOWED";
    } else {
        code = StatusCode::INTERNAL_SERVER_ERROR;
        message = "UNHANDLED_REJECTION";
    }

    Ok(warp::reply::with_status(message,code))
}
