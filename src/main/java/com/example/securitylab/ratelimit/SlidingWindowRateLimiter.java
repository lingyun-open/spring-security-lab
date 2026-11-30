package com.example.securitylab.ratelimit;

import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 单机滑动窗口限流：记录每次请求时间戳，窗口内超过阈值就拒绝。
 * 多实例部署要换成 Redis（INCR + EXPIRE 或 ZSET），否则每个实例各算各的。
 */
@Component
public class SlidingWindowRateLimiter {

    private final Map<String, Deque<Long>> hits = new ConcurrentHashMap<>();

    public boolean tryAcquire(String key, int limit, Duration window) {
        long now = System.currentTimeMillis();
        long from = now - window.toMillis();

        Deque<Long> queue = hits.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (queue) {
            while (!queue.isEmpty() && queue.peekFirst() <= from) {
                queue.pollFirst();
            }
            if (queue.size() >= limit) {
                return false;
            }
            queue.addLast(now);
            return true;
        }
    }

    /** 距离窗口内最早一次请求滑出还需要多少秒（给 Retry-After 用） */
    public long retryAfterSeconds(String key, Duration window) {
        Deque<Long> queue = hits.get(key);
        if (queue == null) {
            return 1;
        }
        synchronized (queue) {
            Long first = queue.peekFirst();
            if (first == null) {
                return 1;
            }
            long wait = window.toMillis() - (System.currentTimeMillis() - first);
            return Math.max(1, (wait + 999) / 1000);
        }
    }

    /** 内存兜底：键太多时清掉空队列 */
    public void evictIdle() {
        hits.entrySet().removeIf(e -> {
            Deque<Long> q = e.getValue();
            synchronized (q) {
                return q.isEmpty();
            }
        });
    }
}
