package com.example.securitylab.auth;

/**
 * 账号因连续登录失败被临时锁定。交给 GlobalExceptionHandler 转成 429。
 */
public class AccountLockedException extends RuntimeException {

    private final long retryAfterSeconds;

    public AccountLockedException(long retryAfterSeconds) {
        super("账号因连续登录失败已被临时锁定，请 " + retryAfterSeconds + " 秒后再试");
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public long getRetryAfterSeconds() {
        return retryAfterSeconds;
    }
}
