package com.example.securitylab.auth;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LoginAttemptServiceTest {

    private LoginAttemptService newService(int maxFailures) {
        LoginLockProperties properties = new LoginLockProperties();
        properties.setMaxFailures(maxFailures);
        properties.setLockMinutes(1);
        return new LoginAttemptService(properties);
    }

    @Test
    void 连续失败达到阈值后锁定() {
        LoginAttemptService service = newService(3);

        service.onFailure("alice");
        service.onFailure("alice");
        service.onFailure("alice");

        assertThatThrownBy(() -> service.assertNotLocked("alice"))
                .isInstanceOf(AccountLockedException.class)
                .hasMessageContaining("锁定");
    }

    @Test
    void 成功登录会清零失败计数() {
        LoginAttemptService service = newService(3);

        service.onFailure("alice");
        service.onFailure("alice");
        service.onSuccess("alice");

        assertThat(service.failures("alice")).isZero();
        service.assertNotLocked("alice");
    }

    @Test
    void 未达阈值不锁定() {
        LoginAttemptService service = newService(3);

        service.onFailure("bob");
        service.assertNotLocked("bob");

        assertThat(service.failures("bob")).isEqualTo(1);
    }

    @Test
    void 用户名大小写归一() {
        LoginAttemptService service = newService(2);

        service.onFailure("Alice");
        service.onFailure("alice");

        assertThatThrownBy(() -> service.assertNotLocked("ALICE"))
                .isInstanceOf(AccountLockedException.class);
    }
}
