use actix_web::{
    body::{EitherBody, MessageBody},
    dev::{ServiceRequest, ServiceResponse},
    http::StatusCode,
    middleware::Next,
    Error, HttpResponse, HttpMessage,
};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::Serialize;
use crate::Claims;

const JWT_SECRET: &str = "TdZdwFRoArZCRYLzYgTTNVITXtPggz27HmpT8kwyW4aU4QYpeumgOUJrCGkX7q7u";

#[derive(Serialize)]
struct ErrorResponse {
    status_code: u16,
    message: &'static str,
}

pub async fn auth_middleware(
     req: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<EitherBody<impl MessageBody>>, Error> {
    if let Some(auth_header) = req.headers().get("Authorization") {
        if let Ok(auth_str) = auth_header.to_str() {
            if auth_str.starts_with("Bearer ") {
                let token = &auth_str[7..];
                let decoding_key = DecodingKey::from_secret(JWT_SECRET.as_ref());
                let validation = Validation::new(Algorithm::HS256);

                match decode::<Claims>(token, &decoding_key, &validation) {
                    Ok(token_data) => {
                        // Store claims inside request extensions so handlers can use them
                        req.extensions_mut().insert(token_data.claims);

                        let res = next.call(req).await?;
                        return Ok(res.map_into_left_body());
                    }
                    Err(_) => {
                        let error_response = ErrorResponse {
                            status_code: StatusCode::UNAUTHORIZED.as_u16(),
                            message: "Invalid token",
                        };
                        let res = req.into_response(
                            HttpResponse::Unauthorized()
                                .json(error_response)
                                .map_into_right_body(),
                        );
                        return Ok(res);
                    }
                }
            }
        }
    }

    // Missing header or wrong format
    let error_response = ErrorResponse {
        status_code: StatusCode::UNAUTHORIZED.as_u16(),
        message: "Missing or malformed Authorization header",
    };
    let res = req.into_response(
        HttpResponse::Unauthorized()
            .json(error_response)
            .map_into_right_body(),
    );
    Ok(res)
}
