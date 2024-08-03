use std::sync::Arc;
use std::error::Error;
use std::time::SystemTime;
use tokio::sync::Mutex;
use std::convert::Infallible;
use std::collections::HashMap;
use std::path::{Path,PathBuf};
use std::fs::File;
use std::io::{BufReader,BufWriter};
use serde::{Deserialize, Serialize};
use warp::{reject,Filter,Rejection,Reply};
use warp::http::{header,Uri,StatusCode,Response};
use rand::Rng;
use pico_args::Arguments;
use base64::prelude::*;

#[derive(Debug,Serialize,Deserialize)]
pub struct UserDB {
    users:HashMap<String,AuthInfo>
}

pub struct Manager<T> where T:Updateable {
    dirty:bool,
    path:PathBuf,
    current:T
}

impl<T> Manager<T> where T:Updateable {
    pub fn new(old_path:&Path)->Self {
	let path = PathBuf::from(old_path);
	match T::load(old_path) {
	    Ok(current) => Self{ dirty:false,
				 path,
				 current },
	    Err(_) => Self{ dirty:true,
			    path,
			    current:T::new()  }
	}
    }

    pub fn flush(&mut self) {
	if self.dirty {
	    match self.current.atomic_replace(&self.path) {
		Ok(()) => self.dirty = false,
		Err(_) => ()
	    }
	}
    }

    pub fn get(&self)->&T {
	&self.current
    }

    pub fn get_mut(&mut self)->&mut T {
	self.dirty = true;
	&mut self.current
    }
}

pub trait Updateable where Self:Sized {
    fn new()->Self;
    fn load(path:&Path)->Result<Self,Box<dyn Error>>;
    fn save(&self,path:&Path)->Result<(),Box<dyn Error>>;
    fn atomic_replace(&self,path:&Path)->Result<(),Box<dyn Error>> {
	let id = random_id();
	let tmp_path = path.with_extension(&id);
	self.save(&tmp_path)?;
	std::fs::rename(tmp_path,path)?;
	Ok(())
    }
}

fn random_id()->String {
    // XXX
    let mut rng = rand::thread_rng();
    let x = rng.gen::<u64>();
    format!("{:016X}",x)
}

impl Updateable for UserDB {
    fn new()->Self {
        Self{ users:HashMap::new() }
    }

    fn load(path:&Path)->Result<Self,Box<dyn Error>> {
	let fd = File::open(path)?;
	let buf = BufReader::new(fd);
	Ok(ron::de::from_reader(buf)?)
    }

    fn save(&self,path:&Path)->Result<(),Box<dyn Error>> {
	let fd = File::create(path)?;
	let buf = BufWriter::new(fd);
	Ok(ron::ser::to_writer(buf,&self)?)
    }
}

impl UserDB {

    // pub fn atomic_replace(&self,path:&Path)->Result<(),Box<dyn Error>> {
    // 	let id = random_id();
    // 	let tmp_path = path.with_extension(&id);
    // 	self.save(&tmp_path)?;
    // 	std::fs::rename(tmp_path,path)?;
    // 	Ok(())
    // }

    pub fn verify(&self,user:&str,pw:&str)->bool {
        if let Some(AuthInfo{ hash }) = self.users.get(user) {
            match argon2::verify_encoded(hash,pw.as_bytes()) {
		Ok(x) => x,
		Err(_) => htpasswd_verify::Hash::parse(hash).check(pw)
	    }
	} else {
            false
        }
    }

    pub fn insert_hash(&mut self,user:&str,hash:&str) {
        self.users.insert(user.to_string(),AuthInfo{ hash:hash.to_string() });
    }

    pub fn insert(&mut self,user:&str,pw:&str)->Result<(),argon2::Error> {
	let config = argon2::Config::default();
	let salt = format!("{}|{}",user,random_id());
	let hash = argon2::hash_encoded(pw.as_bytes(),salt.as_bytes(),&config)?;
        self.users.insert(user.to_string(),AuthInfo{ hash:hash.to_string() });
	Ok(())
    }
}

#[derive(Debug,Serialize,Deserialize)]
pub struct AuthPolicy {
    groups:HashMap<String,String>,
    allowed:HashMap<String,Vec<String>>
}

impl AuthPolicy {
    pub fn load(path:&Path)->Result<Self,Box<dyn Error>> {
	let fd = File::open(path)?;
	let buf = BufReader::new(fd);
	Ok(ron::de::from_reader(buf)?)
    }

    pub fn check(&self,user:&str,uri:&str)->bool {
	println!("Check user={} uri={}",user,uri);
	if let Ok(uri) = uri.parse::<Uri>() {
	    if let Some(group) = self.groups.get(user) {
		println!("User in group {}",group);
		if let Some(alw) = self.allowed.get(group) {
		    let p = uri.path();
		    println!("Path is {}",p);
		    for v in alw.iter() {
			if p.starts_with(v) {
			    println!("Found prefix {}",v);
			    return true;
	 		} else {
			    println!("String {} not a prefix of path",v);
			}
		    }
		    println!("No matching prefix");
		    false
		} else {
		    println!("No access list found for group");
		    false
		}
	    } else {
		println!("Could not find group");
		false
	    }
	} else {
	    println!("Bad URI");
	    false
	}
    }
}

#[derive(Debug,Serialize,Deserialize)]
struct AuthInfo {
    hash:String
}

#[derive(Debug)]
enum Unauthorized {
    Login,
    Failed,
    ForbiddenByPolicy,
    Error(&'static str)
}

impl reject::Reject for Unauthorized { }

const HTML_HEADER : &'static str =
    r#"<?xml version="1.0"?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" lang="en" xml:lang="en">
<head>
<title>E×H R&amp;D</title>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8"/>
</head>
<body>"#;

const HTML_FOOTER : &'static str = r#"</body></html>"#;

fn login_html(uri:&str)->String {
    format!(r#"{}
<h1>Authentication required</h1>
<p>
<form action="/signin/authenticate" method="post">
<ul>
  <li><label for="user">User</label><input type="text" name="user">
  <li><label for="password">Password</label> <input type="password" name="password">
  <li><input type="submit" value="Send">
  <input type="hidden" name="uri" value="{}">
</ul>
<p>
<a href="/signin/change">Change your password</a>
</form>{}"#,
	    HTML_HEADER,
	    uri,
	    HTML_FOOTER) // ENCODE
}

fn change_html()->String {
    format!(r#"{}
<h1>Change password</h1>
<p>
<form action="/signin/change_password" method="post">
<ul>
  <li><label for="user">User</label> <input type="text" name="user">
  <li><label for="current_password">Current password</label> <input type="password" name="current_password">
  <li><label for="new_password1">New password</label> <input type="password" name="new_password1">
  <li><label for="new_password2">Repeat new password</label> <input type="password" name="new_password2">
  <li><input type="submit" value="Send">
</ul>
</form>{}"#,
	    HTML_HEADER,
	    HTML_FOOTER)
	.to_string()
}

fn create_html()->String {
    format!(r#"{}
<h1>Create or update a user</h1>
<p>
<form action="/admin/create_user" method="post">
<ul>
  <li><label for="user">User</label> <input type="text" name="user">
  <li><label for="new_password1">New password</label> <input type="password" name="new_password1">
  <li><label for="new_password2">Repeat new password</label> <input type="password" name="new_password2">
  <li><input type="submit" value="Send">
</ul>
</form>{}"#,
	    HTML_HEADER,
	    HTML_FOOTER)
	.to_string()
}

pub struct Session {
    user:String,
    t0:SystemTime
}

pub struct Sessions {
    active:HashMap<String,Session>
}

impl Sessions {
    pub const MAX_AGE : u64 = 8*3600;
    
    pub fn new()->Self {
        Self{ active:HashMap::new() }
    }

    pub fn open(&mut self,user:&str)->String {
        let id = random_id();
	let t0 = SystemTime::now();
        let s = Session{ user:user.to_string(), t0 };
        self.active.insert(id.clone(),s);
        id
    }

    pub fn verify(&mut self,id:&str)->Option<&mut Session> {
        if let Some(s) = self.active.get_mut(id) {
            let t = SystemTime::now();
	    match t.duration_since(s.t0) {
		Ok(d) => {
                    if d.as_secs_f64() < Self::MAX_AGE as f64 {
                        s.t0 = t;
                        Some(s)
                    } else {
                        None
                    }
                },
		Err(_) => None
	    }
        } else {
            None
        }
    }

    pub fn close(&mut self,id:&str) {
        self.active.remove(id);
    }
}

fn auth_response(user:String)->Response<String> {
    warp::http::Response::builder()
        //.status(StatusCode::FOUND)
        // .header(
        //     header::LOCATION,
        //     uri.to_string())
        .header(
            header::HeaderName::from_bytes("x-forwarded-user".as_bytes()).unwrap(),
            user)
        // .header(
        //     header::SET_COOKIE,
        //     format!("X-Token={}; path=/; max-age={}",sid,Sessions::MAX_AGE))
        .header("content-type","text/plain; charset=utf-8")
        .body("PROCEED".to_string()).unwrap()
}

#[tokio::main]
async fn main() {
    let mut args = Arguments::from_env();

    let port : u16 = args.opt_value_from_str("--port").unwrap().unwrap_or(3030);
    
    let user_db_path = Path::new("user.db");
    let policy_path = Path::new("policy.ron");

    let user_db : Manager<UserDB> = Manager::new(&user_db_path);
    let user_db = Arc::new(Mutex::new(user_db));
    let user_db = warp::any().map(move || Arc::clone(&user_db));

    let sessions = Sessions::new();
    let sessions = Arc::new(Mutex::new(sessions));
    let sessions = warp::any().map(move || Arc::clone(&sessions));

    let policy = Arc::new(AuthPolicy::load(policy_path).expect("Cannot load policy"));
    let policy = warp::any().map(move || Arc::clone(&policy));

    let verify =
        warp::path!("verify")
        .and(warp::header("X-Original-URI"))
        .and(warp::cookie::optional("X-Token"))
        .and(warp::header::optional("Authorization"))
        .and(user_db.clone())
        .and(sessions.clone())
        .and(policy)
        .and_then(|
                  original_uri:String,
                  token:Option<String>,
		  auth:Option<String>,
		  user_db:Arc<Mutex<Manager<UserDB>>>,
		  sessions:Arc<Mutex<Sessions>>,
		  policy:Arc<AuthPolicy>|
             async move {
                 println!("Got VERIFY request for {}",original_uri);
                 let mut sessions = sessions.lock().await;
		 if let Some(t) = token {
		     if let Some(s) = sessions.verify(&t) {
			 if policy.check(&s.user,&original_uri) {
			     Ok(auth_response(s.user.clone()))
			 } else {
			     Err(reject::custom(Unauthorized::ForbiddenByPolicy))
			 }
		     } else {
			 Err(reject::custom(Unauthorized::Failed))
		     }
		 } else {
		     // No session, see if we have credentials
		     println!("No session");
		     match auth {
			 None => {
			     println!("No authorization");
			     Err(reject::custom(Unauthorized::Login))
			 },
			 Some(au) => {
			     println!("Got auth {}",au);
			     let s : Vec<&str> = au.splitn(2,' ').collect();
			     if s.len() == 2 {
				 let scheme = s[0];
				 println!("Scheme {}",scheme);
				 if scheme == "Basic" {
				     let u = s[1];
				     match BASE64_STANDARD.decode(u) {
					 Err(e) => {
					     println!("Error decoding base64: {:?}",e);
					     Err(reject::custom(Unauthorized::Error("BASE64 DECODING")))
					 },
					 Ok(cr) => {
					     if let Ok(cr) = String::from_utf8(cr) {
						 println!("Credentials: {}",cr);
						 let comps : Vec<&str> = cr.splitn(2,':').collect();
						 if comps.len() != 2 {
						     Err(reject::custom(Unauthorized::Error("CREDENTIAL COMPONENT COUNT")))
						 } else {
						     let user = comps[0];
						     let password = comps[1];
						     // println!("User: {}, password: {}",user,password);
						     let user_db = user_db.lock().await;
						     if user_db.get().verify(user,password) {

							 //Ok("HELLO")
                                                         Ok(auth_response(user.to_string()))
						     } else {
							 Err(reject::custom(Unauthorized::Failed))
						     }
						 }
					     } else {
						 Err(reject::custom(Unauthorized::Error("UTF-8 DECODING")))
					     }
					 }
				     }
				 } else {
				     Err(reject::custom(Unauthorized::Error("AUTHENTICATION SCHEME")))
				 }
			     } else {
				 Err(reject::custom(Unauthorized::Error("AUTHENTICATION HEADER COMPONENT COUNT")))
			     }
			 }
		     }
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

    let change =
        warp::path!("change")
        .map(|| {
            warp::http::Response::builder()
                .header("content-type","text/html; charset=utf-8")
                .body(change_html())
        });

    let create =
        warp::path!("create")
        .map(|| {
            warp::http::Response::builder()
                .header("content-type","text/html; charset=utf-8")
                .body(create_html())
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
            user_db:Arc<Mutex<Manager<UserDB>>>,
            sessions:Arc<Mutex<Sessions>>|
            async move {
                //println!("AUTHENTICATE user={} password={}",r.user,r.password);
                let user_db = user_db.lock().await;
                let outcome = user_db.get().verify(&r.user,&r.password);
                if outcome {
                    let mut sessions = sessions.lock().await;
                    let sid = sessions.open(&r.user);
                    println!("Redirecting to {}...",r.uri);
                    if let Ok(uri) = r.uri.parse::<Uri>() {
                        let resp = Response::builder()
                            .status(StatusCode::FOUND)
                            .header(
                                header::LOCATION,
                                uri.to_string())
                            .header(
                                header::SET_COOKIE,
                                format!("X-Token={}; path=/; max-age={}",sid,Sessions::MAX_AGE))
			    .header("content-type","text/plain; charset=utf-8")
                            .body("PROCEED");
                        Ok(resp)
                    } else {
                        Err(reject::custom(Unauthorized::Error("INVALID REDIRECTION URI")))
                    }
                } else {
                    Err(reject::custom(Unauthorized::Failed))
                }
            });

    #[derive(Debug,Serialize,Deserialize)]
    struct CreateUserRequest {
        user:String,
        new_password1:String,
        new_password2:String
    }

    let create_user =
        warp::path!("create_user")
        .and(warp::body::form())
        .and(user_db.clone())
        .and(sessions.clone())
        .and_then(
            |r:CreateUserRequest,
	    user_db:Arc<Mutex<Manager<UserDB>>>,
	    _sessions:Arc<Mutex<Sessions>>|
	    async move {
                println!("CREATE USER PASSWORD");
		if r.new_password1 != r.new_password2 {
		    println!("New passwords do not match");
                    Err(reject::custom(Unauthorized::Error("MISMATCHED PASSWORDS")))
		} else {
		    let mut user_db = user_db.lock().await;
		    if let Ok(()) = user_db.get_mut().insert(&r.user,&r.new_password2) {
			user_db.flush();
			Ok("USER CREATED")
		    } else {
			println!("Error updating password");
			Err(reject::custom(Unauthorized::Error("INTERNAL ERROR")))
		    }
		}
	    });

    #[derive(Debug,Serialize,Deserialize)]
    struct ChangePasswordRequest {
        user:String,
        current_password:String,
        new_password1:String,
        new_password2:String
    }

    let change_password =
        warp::path!("change_password")
        .and(warp::body::form())
        .and(user_db.clone())
        .and(sessions.clone())
        .and_then(
            |r:ChangePasswordRequest,
	    user_db:Arc<Mutex<Manager<UserDB>>>,
	    _sessions:Arc<Mutex<Sessions>>|
	    async move {
                // println!("CHANGE PASSWORD for {:?} {:?}",
		// 	 user,current_password);
		if r.new_password1 != r.new_password2 {
		    println!("New passwords do not match");
                    Err(reject::custom(Unauthorized::Error("MISMATCHED PASSWORDS")))
		} else {
		    let mut user_db = user_db.lock().await;
		    let outcome = user_db.get().verify(&r.user,&r.current_password);
		    println!("Password verification: {}",outcome);
		    if outcome {
			if let Ok(()) = user_db.get_mut().insert(&r.user,&r.new_password2) {
			    user_db.flush();
			    Ok("YUPPI")
			} else {
			    println!("Error updating password");
			    Err(reject::custom(Unauthorized::Error("INTERNAL ERROR")))
			}
		    } else {
			println!("Invalid password");
			Err(reject::custom(Unauthorized::Failed))
		    }
		}
	    });

    let routes_get =
	warp::get()
	.and(login.or(change));

    let routes_post =
	warp::post()
	.and(authenticate.or(change_password));

    let routes_get_admin =
	warp::get()
	.and(create);

    let routes_post_admin =
	warp::post()
	.and(create_user);

    let routes =
        verify
        .or(
            warp::path("signin")
                .and(
                    routes_get
                        .or(routes_post)))
	.or(
	    warp::path("admin")
		.and(routes_get_admin
		     .or(routes_post_admin)))
        .recover(handle_rejection);

    warp::serve(routes)
        .run(([127, 0, 0, 1], port))
        .await;
}

async fn handle_rejection(err: Rejection) -> Result<impl Reply, Infallible> {
    let realm = "partage";
    if let Some(Unauthorized::Login) = err.find() {
	Ok(warp::http::Response::builder()
	   .header("content-type","text/plain; charset=utf-8")
	   .status(StatusCode::UNAUTHORIZED)
	   .header(
	       header::WWW_AUTHENTICATE,
	       format!("Basic realm=\"{}\"",realm)) // XXX escape?
	   .header("content-type","text/plain; charset=utf-8")
	   .body("PLEASE LOGIN".to_string())
	   .unwrap())
    } else if let Some(Unauthorized::Failed) = err.find() {
	Ok(warp::http::Response::builder()
	   .header("content-type","text/plain; charset=utf-8")
	   .status(StatusCode::UNAUTHORIZED)
	   .body("AUTHORIZATION FAILURE".to_string())
	   .unwrap())
    } else if let Some(Unauthorized::ForbiddenByPolicy) = err.find() {
	Ok(warp::http::Response::builder()
	   .header("content-type","text/plain; charset=utf-8")
	   .status(StatusCode::FORBIDDEN)
	   .body("FORBIDDEN BY POLICY".to_string())
	   .unwrap())
    } else if let Some(Unauthorized::Error(msg)) = err.find() {
	Ok(warp::http::Response::builder()
	   .header("content-type","text/plain; charset=utf-8")
	   .status(StatusCode::UNAUTHORIZED)
	   .body(format!("AUTHORIZATION ERROR {}",msg).to_string())
	   .unwrap())
    } else {
	let code;
	let message;

	if err.is_not_found() {
	    code = StatusCode::NOT_FOUND;
	    message = "NOT_FOUND";
	} else if let Some(_) = err.find::<warp::reject::MethodNotAllowed>() {
	    code = StatusCode::METHOD_NOT_ALLOWED;
	    message = "METHOD_NOT_ALLOWED";
	} else if let Some(_) = err.find::<warp::reject::MethodNotAllowed>() {
	    code = StatusCode::METHOD_NOT_ALLOWED;
	    message = "METHOD_NOT_ALLOWED";
	} else {
	    code = StatusCode::INTERNAL_SERVER_ERROR;
	    message = "UNHANDLED_REJECTION";
	}

	Ok(warp::http::Response::builder()
	   .header("content-type","text/plain; charset=utf-8")
	   .status(code)
	   .body(message.to_string())
	   .unwrap())
    }
}
