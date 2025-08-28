mod token_middleware;

use actix_web::{get, web, App, HttpResponse, HttpServer, Responder};
use actix_web_httpauth::headers::authorization::{Authorization, Bearer};
use jsonwebtoken::{encode, Header, EncodingKey,decode, DecodingKey, Validation, Algorithm};
use r2d2::Pool;
use r2d2_oracle::OracleConnectionManager;
use serde::{Deserialize, Serialize};
use serde_json::json;
use lettre::{Message, SmtpTransport, Transport, transport::smtp::authentication::Credentials};
use std::time::{SystemTime, UNIX_EPOCH};
use actix_web::middleware::from_fn;
use token_middleware::auth_middleware;
//use std::env; // Added to fix the unresolved module error



#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init();
    dotenv::dotenv().ok();

    let db_url = "10.22.27.5:1521/pdbemailsend";
    let pool = init_db_pool(db_url);

    println!("Server running at http://127.0.0.1:8087");

    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .route("/login_user", web::post().to(login_user))
            .service(get_user_info)
            .service(
                web::scope("")
                    .wrap(from_fn(auth_middleware))
                    .route("/sendEmail", web::post().to(send_email))
            )
    })
    .bind(("0.0.0.0", 8087))?
    .run()
    .await
}

fn init_db_pool(db_url: &str) -> Pool<OracleConnectionManager> {
    let manager = OracleConnectionManager::new("pdbadmin", "ict2s1m2025Email", db_url);
    Pool::builder()
        .max_size(10)
        .build(manager)
        .expect("Failed to create pool")
}

#[derive(Debug, Deserialize)]
struct SenderEmailInfo {
    sender_email: String,
    app_key: String,
}

#[derive(Debug, Deserialize)]
struct CaoEmailQuery {
    to_email: String,
    subject: String,
    body_html: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    sub: String,
    exp: u64,
}

// Define a struct for the response
#[derive(Serialize)]
struct UserInfoResponse {
    user_id: String,
    user_info:String,
    status: String,
}

const ACCESS_TOKEN_EXPIRY: u64 = 9000;   // 2.5h
const JWT_SECRET: &str = "TdZdwFRoArZCRYLzYgTTNVITXtPggz27HmpT8kwyW4aU4QYpeumgOUJrCGkX7q7u";



async fn send_email(
//     header: web::Header<actix_web::http::header::Authorization<actix_web::http::header::Bearer>>,
    pool: web::Data<Pool<OracleConnectionManager>>,
    query: web::Json<CaoEmailQuery>,
) -> impl Responder {
    let conn = match pool.get() {
        Ok(conn) => conn,
        Err(_) => return HttpResponse::InternalServerError().json(json!({"error": "DB connection failed"})),
    };

    // Fetch sender email JSON
    let row = match conn.query_row("SELECT pkg_email.GET_SENDER_EMAIL() FROM DUAL", &[]) {
        Ok(row) => row,
        Err(e) => {
            eprintln!("Error executing query: {}", e);
            return HttpResponse::InternalServerError().json(json!({"error": "Failed to get sender email"}));
        }
    };
    let json_data: String = row.get(0).unwrap_or_default();

    let parsed: SenderEmailInfo = match serde_json::from_str(&json_data) {
        Ok(p) => p,
        Err(_) => return HttpResponse::InternalServerError().json(json!({"error": "Invalid JSON from DB"})),
    };

    let from_email = parsed.sender_email;
    let app_key = parsed.app_key;

    let email = Message::builder()
        .from(from_email.parse().unwrap())
        .to(query.to_email.parse().unwrap())
        .subject(&query.subject)
        .body(query.body_html.clone())
        .unwrap();

    let creds = Credentials::new(from_email.clone(), app_key);

    let mailer = SmtpTransport::relay("smtp.gmail.com")
        .unwrap()
        .credentials(creds)
        .build();

    match mailer.send(&email) {
        Ok(_) => {
            println!("Email sent successfully!");
            let log_sql = "BEGIN PKG_EMAIL.SAVE_EMAIL_SENDING_LOG(:1, :2, :3, :4, :5, :6, :7); END;";
            let status: i32 = 1;
            let error_msg = "NO Error";

            match conn.execute(
                log_sql,
                &[
                    &query.to_email,
                    &from_email,
                    &query.subject,
                    &query.body_html,
                    &"Testing_122323".to_string(),
                    &status,
                    &error_msg.to_string(),
                ],
            ) {
                Ok(_) => HttpResponse::Ok().json(json!({"message": "Email sent and logged to DB"})),
                Err(e) => HttpResponse::InternalServerError().json(json!({"error": format!("Email sent, log failed: {}", e)})),
            }
        }
        Err(e) => HttpResponse::InternalServerError().json(json!({"error": format!("Failed to send email: {}", e)})),
    }
}



fn generate_token(user_id: &str, expiry: u64) -> String {
    let expiration = SystemTime::now()
        .duration_since(UNIX_EPOCH).unwrap()
        .as_secs() + expiry;

    let claims = Claims {
        sub: user_id.to_owned(),
        exp: expiration as u64,
    };

    encode(&Header::default(), &claims, &EncodingKey::from_secret(JWT_SECRET.as_ref())).unwrap()
}

// pub async fn login_user(_req: HttpRequest) -> HttpResponse {
//     let access_token = generate_token("1", ACCESS_TOKEN_EXPIRY);
//     HttpResponse::Ok().json(json!({
//         "access_token": access_token,
//         "token_type": "bearer",
//         "expire_in": ACCESS_TOKEN_EXPIRY
//     }))
// }
#[derive(Debug, Deserialize)]
struct UserResponse {
    user_id: Option<String>, // Use String instead of str
    status: String,
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    client_name: String,
    client_app_key: String,
}

pub async fn login_user(
    pool: web::Data<Pool<OracleConnectionManager>>,
    payload: web::Json<LoginRequest>,
) -> HttpResponse {

  //  println(payload);
    // Get a database connection from the pool
    let conn = match pool.get() {
        Ok(conn) => conn,
        Err(e) => {
            eprintln!("Error getting DB connection: {}", e);
            return HttpResponse::InternalServerError().json(json!({"error": "Database connection failed"}));
        }
    };

    // Call PKG_AUTH.GET_USER_BY_NAME
    let query = "SELECT PKG_AUTH.GET_USER_BY_NAME(:1, :2) FROM DUAL";

    let row = match conn.query_row(query, &[&payload.client_name, &payload.client_app_key]) {
        Ok(row) => row,
        Err(e) => {
            eprintln!("Error executing query: {}", e);
            return HttpResponse::InternalServerError().json(json!({"error": "Failed to execute query"}));
        }
    };

    // Extract and print the CLOB result
    let clob: String = match row.get(0) {
        Ok(clob) => {
            println!("CLOB value: {}", clob); // Print the CLOB value
            clob
        }
        Err(e) => {
            eprintln!("Error retrieving CLOB: {}", e);
            return HttpResponse::InternalServerError().json(json!({"error": "Failed to retrieve CLOB"}));
        }
    };

    let user_response: UserResponse = match serde_json::from_str(&clob) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("Error parsing CLOB JSON: {}", e);
            return HttpResponse::InternalServerError().json(json!({"error": "Invalid JSON from database"}));
        }
    };

    // Check if authentication was successful
    if user_response.status != "success" {
        let error_msg = user_response.message.unwrap_or_else(|| "Invalid username or password".to_string());
        return HttpResponse::Unauthorized().json(json!({"error": error_msg}));
    }

    let user_id = match user_response.user_id {
        Some(id) => id,
        None => {
            return HttpResponse::InternalServerError().json(json!({"error": "User ID not found in response"}));
        }
    };

    // Generate JWT token
    let access_token = generate_token(&user_id, ACCESS_TOKEN_EXPIRY);

    // Return successful response
    HttpResponse::Ok().json(json!({
        "access_token": access_token,
        "token_type": "bearer",
        "expire_in": ACCESS_TOKEN_EXPIRY
    }))
}

#[get("/get_user_info")]
async fn get_user_info(
        header: web::Header<Authorization<Bearer>>,
         pool: web::Data<Pool<OracleConnectionManager>>,
    ) -> impl Responder {
    let bearer = header.into_inner(); // Get Bearer struct from Authorization
    let token = bearer.into_scheme().token().to_string();


    // Load secret key from environment variable
    let secret = JWT_SECRET;
//     let secret = match env::var("JWT_SECRET") {
//        Ok(secret) => secret,
//         Err(_) => {
//             return HttpResponse::InternalServerError().json(serde_json::json!({
//                 "error": "JWT_SECRET environment variable not set"
//             }));
//         }
//     };
//




    // Decode and verify the token
    let validation = Validation::new(Algorithm::HS256);
    let token_data = match decode::<Claims>(&token, &DecodingKey::from_secret(secret.as_bytes()), &validation) {
        Ok(data) => data,
        Err(err) => {
            if err.to_string().contains("InvalidSignature") {
                return HttpResponse::Unauthorized().json(serde_json::json!({
                    "error": "Invalid signature: incorrect or missing secret key"
                }));
            }
            return HttpResponse::Unauthorized().json(serde_json::json!({
                "error": format!("Failed to decode token: {}", err)
            }));
        }
    };

    // Extract claims
    let claims = token_data.claims;

    // Check if token is expired
    let current_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_secs();
    if claims.exp < current_time {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": format!("Token expired at {} (current time: {})", claims.exp, current_time)
        }));
    }

    let conn = match pool.get() {
        Ok(conn) => conn,
        Err(e) => {
            eprintln!("Error getting DB connection: {}", e);
            return HttpResponse::InternalServerError().json(json!({"error": "Database connection failed"}));
        }
    };

    // Call PKG_AUTH.GET_USER_BY_NAME
    let query = "SELECT PKG_AUTH.GET_USER_BY_USER_ID(:1) FROM DUAL";
    let row = match conn.query_row(query, &[&claims.sub ]) {
        Ok(row) => row,
        Err(e) => {
            eprintln!("Error executing query: {}", e);
            return HttpResponse::InternalServerError().json(json!({"error": "Failed to execute query"}));
        }
    };

    let clob: String = match row.get(0) {
        Ok(clob) => clob,
        Err(e) => {
            eprintln!("Error retrieving CLOB: {}", e);
            return HttpResponse::InternalServerError().json(json!({"error": "Failed to retrieve CLOB"}));
        }
    };


    // Simulate fetching user info (replace with actual API or database call)
    let user_info = UserInfoResponse {
        user_id: claims.sub,
        user_info:clob.to_string(),
        status: "success".to_string(),
    };

    HttpResponse::Ok().json(user_info)
}