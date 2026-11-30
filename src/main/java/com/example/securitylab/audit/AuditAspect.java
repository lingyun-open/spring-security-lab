package com.example.securitylab.audit;

import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.stereotype.Component;

/**
 * @Audited 的实现：环绕通知，记录方法名与异常类型。
 * 放在切面里而不是每个 Controller 手写，业务代码只加一行注解。
 */
@Aspect
@Component
public class AuditAspect {

    private final AuditService auditService;

    public AuditAspect(AuditService auditService) {
        this.auditService = auditService;
    }

    @Around("@annotation(audited)")
    public Object around(ProceedingJoinPoint joinPoint, Audited audited) throws Throwable {
        String target = joinPoint.getSignature().toShortString();
        try {
            Object result = joinPoint.proceed();
            auditService.record(audited.value(), target, true);
            return result;
        } catch (Throwable ex) {
            auditService.record(audited.value(), target + " -> " + ex.getClass().getSimpleName(), false);
            throw ex;
        }
    }
}
