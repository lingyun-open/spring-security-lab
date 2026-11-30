package com.example.securitylab.auth;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "security-lab.login-lock")
public class LoginLockProperties {

    /** 连续失败多少次后锁定账号 */
    private int maxFailures = 5;

    /** 锁定时长（分钟） */
    private int lockMinutes = 5;

    public int getMaxFailures() {
        return maxFailures;
    }

    public void setMaxFailures(int maxFailures) {
        this.maxFailures = maxFailures;
    }

    public int getLockMinutes() {
        return lockMinutes;
    }

    public void setLockMinutes(int lockMinutes) {
        this.lockMinutes = lockMinutes;
    }
}
