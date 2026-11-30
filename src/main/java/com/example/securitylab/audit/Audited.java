package com.example.securitylab.audit;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 标在需要留痕的方法上，由 {@link AuditAspect} 记录成功/失败。
 * 只适合"低噪音"的关键操作；读多写少的列表接口别加，否则审计表会被刷爆。
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface Audited {

    /** 动作名，建议用 领域_动作，如 ORDER_CREATE */
    String value();
}
