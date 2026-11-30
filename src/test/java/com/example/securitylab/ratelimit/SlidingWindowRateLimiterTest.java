package com.example.securitylab.ratelimit;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

class SlidingWindowRateLimiterTest {

    private static final Duration WINDOW = Duration.ofMinutes(1);

    @Test
    void 达到阈值后拒绝() {
        SlidingWindowRateLimiter limiter = new SlidingWindowRateLimiter();

        assertThat(limiter.tryAcquire("login|1.1.1.1", 3, WINDOW)).isTrue();
        assertThat(limiter.tryAcquire("login|1.1.1.1", 3, WINDOW)).isTrue();
        assertThat(limiter.tryAcquire("login|1.1.1.1", 3, WINDOW)).isTrue();
        assertThat(limiter.tryAcquire("login|1.1.1.1", 3, WINDOW)).isFalse();
    }

    @Test
    void 不同IP互不影响() {
        SlidingWindowRateLimiter limiter = new SlidingWindowRateLimiter();
        limiter.tryAcquire("login|1.1.1.1", 1, WINDOW);

        assertThat(limiter.tryAcquire("login|1.1.1.1", 1, WINDOW)).isFalse();
        assertThat(limiter.tryAcquire("login|2.2.2.2", 1, WINDOW)).isTrue();
    }

    @Test
    void 窗口滑过后重新放行() throws InterruptedException {
        SlidingWindowRateLimiter limiter = new SlidingWindowRateLimiter();
        Duration shortWindow = Duration.ofMillis(300);

        assertThat(limiter.tryAcquire("login|3.3.3.3", 1, shortWindow)).isTrue();
        assertThat(limiter.tryAcquire("login|3.3.3.3", 1, shortWindow)).isFalse();

        Thread.sleep(350);
        assertThat(limiter.tryAcquire("login|3.3.3.3", 1, shortWindow)).isTrue();
    }
}
