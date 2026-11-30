package com.example.securitylab.audit;

/**
 * 审计动作名统一定义在这，方便检索和告警规则匹配。
 */
public final class AuditActions {

    public static final String LOGIN_SUCCESS = "LOGIN_SUCCESS";
    public static final String LOGIN_FAILURE = "LOGIN_FAILURE";
    public static final String CAPTCHA_FAILURE = "CAPTCHA_FAILURE";
    public static final String ACCOUNT_LOCKED = "ACCOUNT_LOCKED";
    public static final String RATE_LIMITED = "RATE_LIMITED";
    public static final String AUTH_REQUIRED = "AUTH_REQUIRED";
    public static final String TOKEN_INVALID = "TOKEN_INVALID";
    public static final String ACCESS_DENIED = "ACCESS_DENIED";
    public static final String OAUTH2_TOKEN = "OAUTH2_TOKEN";

    private AuditActions() {
    }
}
