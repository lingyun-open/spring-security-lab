package com.example.securitylab.captcha;

/**
 * 下发给前端的验证码：id 用来换答案，图片是 base64 PNG。
 * 注意：code 字段不在这里，答案只存在服务端。
 */
public record Captcha(String captchaId, String imageBase64, long expireSeconds) {
}
