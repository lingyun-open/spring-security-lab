package com.example.securitylab.dto;

import org.springframework.http.HttpStatus;

import java.time.Instant;

/**
 * 统一错误响应，401/403/400 都长这样，前端好处理。
 */
public record ErrorResponse(
        int status,
        String error,
        String message,
        String path,
        Instant timestamp
) {
    public static ErrorResponse of(HttpStatus status, String message, String path) {
        return new ErrorResponse(status.value(), status.getReasonPhrase(), message, path, Instant.now());
    }
}
