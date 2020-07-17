use std::sync::Arc;
use tokio::sync::Mutex;
use std::convert::Infallible;
use std::collections::HashMap;
use serde::{Deserialize, Serialize};
use warp::{reject,Filter,Rejection,Reply};
use warp::http::{header,Uri,StatusCode,Response};
use rand::Rng;

#[derive(Debug,Serialize,Deserialize)]
pub struct UserDB {
    users:HashMap<String,AuthInfo>
}

impl UserDB {
    pub fn new()->Self {
        Self{ users:HashMap::new() }
    }

    pub fn verify(&self,user:&str,pw:&str)->bool {
        if let Some(AuthInfo{ hash }) = self.users.get(user) {
            argon2::verify_encoded(hash,pw.as_bytes()).unwrap_or(false)
        } else {
            false
        }
    }

    pub fn insert(&mut self,user:&str,hash:&str) {
        self.users.insert(user.to_string(),AuthInfo{ hash:hash.to_string() });
    }
}

#[derive(Debug,Serialize,Deserialize)]
struct AuthInfo {
    hash:String
}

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

// WWW-Authenticate: Basic realm="Partage"\r\n

pub struct Sessions {
    active:HashMap<String,String>
}

impl Sessions {
    pub fn new()->Self {
        Self{ active:HashMap::new() }
    }

    fn random_id(&mut self)->String {
        // XXX
        let mut rng = rand::thread_rng();
        let x = rng.gen::<u64>();
        format!("{:016X}",x)
    }

    pub fn open(&mut self,user:&str)->String {
        let id = self.random_id();
        self.active.insert(id.clone(),user.to_string());
        id
    }

    pub fn verify(&self,id:&str)->bool {
        if let Some(x) = self.active.get(id) {
            true
        } else {
            false
        }
    }

    pub fn close(&mut self,id:&str) {
        self.active.remove(id);
    }
}

#[tokio::main]
async fn main() {
    let mut user_db = UserDB::new();
    user_db.insert("root","$argon2i$v=19$m=16,t=2,p=1$UnNraTlUZGlFSldtd0RNcw$scsOFk+DK+fdWGkvnxr3Ng");
    let user_db = Arc::new(Mutex::new(user_db));
    let user_db = warp::any().map(move || Arc::clone(&user_db));

    let mut sessions = Sessions::new();
    let sessions = Arc::new(Mutex::new(sessions));
    let sessions = warp::any().map(move || Arc::clone(&sessions));

    // GET /hello/warp => 200 OK with body "Hello, warp!"
    let verify =
        warp::path!("verify")
        .and(warp::header("X-Original-URI"))
        .and(warp::cookie::optional("X-Token"))
        .and(warp::header::optional("Authorization"))
        .and(user_db.clone())
        .and(sessions.clone())
        .and_then(|
                  original_uri:String,
                  token:Option<String>,
		  auth:Option<String>,
		  user_db:Arc<Mutex<UserDB>>,
		  sessions:Arc<Mutex<Sessions>>|
        //.map(|header:String,token:String|
             async move {
                 println!("Got VERIFY request for {}",original_uri);
                 let sessions = sessions.lock().await;
                 let ok =
                     if let Some(t) = token {
                         sessions.verify(&t)
                     } else {
			 // No session, see if we have credentials
			 println!("No session");
			 match auth {
			     None => {
				 println!("No authorization");
				 false
			     },
			     Some(au) => {
				 println!("Got auth {}",au);
				 let s : Vec<&str> = au.splitn(2,' ').collect();
				 if s.len() == 2 {
				     let scheme = s[0];
				     println!("Scheme {}",scheme);
				     if scheme == "Basic" {
					 let u = s[1];
					 match base64::decode(u) {
					     Err(e) => {
						 println!("Error decoding base64: {:?}",e);
						 false
					     },
					     Ok(cr) => {
						 if let Ok(cr) = String::from_utf8(cr) {
						     println!("Credentials: {}",cr);
						     let comps : Vec<&str> = cr.splitn(2,':').collect();
						     if comps.len() != 2 {
							 println!("Invalid number of components in credentials");
							 false
						     } else {
							 let user = comps[0];
							 let password = comps[1];
							 println!("User: {}, password: {}",user,password);
							 let user_db = user_db.lock().await;
							 user_db.verify(user,password)
						     }
						 } else {
						     println!("Invalid UTF-8");
						     false
						 }
					     }
					 }
				     } else {
					 println!("Unknown scheme {}",scheme);
					 false
				     }
				 } else {
				     println!("Invalid number of components {}",s.len());
				     false
				 }
				     
			     }
			 }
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
        .and(user_db.clone())
        .and(sessions.clone())
        .and_then(
            |r:AuthenticateRequest,
            user_db:Arc<Mutex<UserDB>>,
            sessions:Arc<Mutex<Sessions>>|
            async move {
                println!("AUTHENTICATE");
                let user_db = user_db.lock().await;
                let outcome = user_db.verify(&r.user,&r.password);
                if outcome {
                    let mut sessions = sessions.lock().await;
                    let sid = sessions.open(&r.user);
                    println!("Redirecting to {}...",r.uri);
                    if let Ok(uri) = r.uri.parse::<Uri>() {
                        let resp = Response::builder()
                            .status(StatusCode::FOUND)
                            .header(
                                header::LOCATION,
                                r.uri)
                            .header(
                                header::SET_COOKIE,
                                format!("X-Token={}; path=/",sid))
                            .body("Whatever");
                        Ok(resp)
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
    let realm = "partage";
    if let Some(Unauthorized) = err.find() {
	Ok(warp::http::Response::builder()
	   .header("content-type","text/plain; charset=utf-8")
	   .status(StatusCode::UNAUTHORIZED)
	   .header(
	       header::WWW_AUTHENTICATE,
	       //header::HeaderName::from_static("WWW-Authenticate"),
	       format!("Basic realm=\"{}\"",realm)) // XXX escape
	   .body("UNAUTHORIZED")
	   .unwrap())
    } else {
	Ok(warp::http::Response::builder()
	    .header("content-type","text/html; charset=utf-8")
	    .body("UNAUTHORIZED2")
	    .unwrap())
	// let code;
	// let message;

	// if err.is_not_found() {
	//     code = StatusCode::NOT_FOUND;
	//     message = "NOT_FOUND";
	// } else if let Some(_) = err.find::<warp::reject::MethodNotAllowed>() {
	//     // We can handle a specific error, here METHOD_NOT_ALLOWED,
	//     // and render it however we want
	//     code = StatusCode::METHOD_NOT_ALLOWED;
	//     message = "METHOD_NOT_ALLOWED";
	// } else if let Some(_) = err.find::<warp::reject::MethodNotAllowed>() {
	//     // We can handle a specific error, here METHOD_NOT_ALLOWED,
	//     // and render it however we want
	//     code = StatusCode::METHOD_NOT_ALLOWED;
	//     message = "METHOD_NOT_ALLOWED";
	// } else {
	//     code = StatusCode::INTERNAL_SERVER_ERROR;
	//     message = "UNHANDLED_REJECTION";
	// }

	// Ok(warp::reply::with_status(message,code))
    }
}
