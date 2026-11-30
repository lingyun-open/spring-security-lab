package com.example.securitylab.auth;

import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 登录失败次数统计与临时锁定（防撞库）。
 *
 * <p>和限流的区别：限流看"请求频率"，这里看"同一账号连续失败次数"。
 * 两者都要有 —— 攻击者可以慢慢试（低频），也可能换 IP 高频打一个账号。
 */
@Service
public class LoginAttemptService {

    private final Map<String, Attempt> attempts = new ConcurrentHashMap<>();
    private final LoginLockProperties properties;

    public LoginAttemptService(LoginLockProperties properties) {
        this.properties = properties;
    }

    /** 已锁定则直接抛 429，不再走密码校验 */
    public void assertNotLocked(String username) {
        Attempt attempt = attempts.get(key(username));
        if (attempt == null || attempt.lockUntil() == null) {
            return;
        }
        Instant now = Instant.now();
        if (attempt.lockUntil().isAfter(now)) {
            long seconds = Duration.between(now, attempt.lockUntil()).toSeconds() + 1;
            throw new AccountLockedException(seconds);
        }
        attempts.remove(key(username));
    }

    /** 记录一次失败，返回当前连续失败次数 */
    public int onFailure(String username) {
        Attempt updated = attempts.compute(key(username), (k, old) -> {
            int failures = (old == null ? 0 : old.failures()) + 1;
            if (failures >= properties.getMaxFailures()) {
                return new Attempt(0, Instant.now().plus(Duration.ofMinutes(properties.getLockMinutes())));
            }
            return new Attempt(failures, null);
        });
        return updated.failures();
    }

    public void onSuccess(String username) {
        attempts.remove(key(username));
    }

    public int failures(String username) {
        Attempt attempt = attempts.get(key(username));
        return attempt == null ? 0 : attempt.failures();
    }

    private String key(String username) {
        return username == null ? "" : username.toLowerCase();
    }

    private record Attempt(int failures, Instant lockUntil) {
    }
}
