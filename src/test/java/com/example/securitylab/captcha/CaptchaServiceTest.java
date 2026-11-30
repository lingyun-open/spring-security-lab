package com.example.securitylab.captcha;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class CaptchaServiceTest {

    private CaptchaService newService(long ttlSeconds) {
        CaptchaProperties properties = new CaptchaProperties();
        properties.setEnabled(true);
        properties.setTtlSeconds(ttlSeconds);
        properties.setLength(4);
        return new CaptchaService(properties);
    }

    @Test
    void 正确答案校验通过且只能用一次() {
        CaptchaService service = newService(120);
        CaptchaService.Issued issued = service.issue();

        String id = issued.captcha().captchaId();
        assertThat(service.verify(id, issued.code())).isTrue();
        // 一次性：第二次必失败，防止同一张图反复撞
        assertThat(service.verify(id, issued.code())).isFalse();
    }

    @Test
    void 错误答案校验失败() {
        CaptchaService service = newService(120);
        CaptchaService.Issued issued = service.issue();

        assertThat(service.verify(issued.captcha().captchaId(), "0000")).isFalse();
    }

    @Test
    void 大小写不敏感() {
        CaptchaService service = newService(120);
        CaptchaService.Issued issued = service.issue();

        assertThat(service.verify(issued.captcha().captchaId(), issued.code().toLowerCase())).isTrue();
    }

    @Test
    void 过期后校验失败() {
        CaptchaService service = newService(-1);
        CaptchaService.Issued issued = service.issue();

        assertThat(service.verify(issued.captcha().captchaId(), issued.code())).isFalse();
    }

    @Test
    void 图片是合法的base64_PNG() {
        CaptchaService service = newService(120);
        CaptchaService.Issued issued = service.issue();

        String png = issued.captcha().imageBase64();
        assertThat(png).isNotBlank();
        byte[] bytes = java.util.Base64.getDecoder().decode(png);
        // PNG magic number
        assertThat(bytes[1]).isEqualTo((byte) 'P');
        assertThat(bytes[2]).isEqualTo((byte) 'N');
        assertThat(bytes[3]).isEqualTo((byte) 'G');
        assertThat(issued.captcha().captchaId()).hasSize(36);
    }
}
