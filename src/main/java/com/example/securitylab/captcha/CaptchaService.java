package com.example.securitylab.captcha;

import org.springframework.stereotype.Service;

import javax.imageio.ImageIO;
import java.awt.AlphaComposite;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.GradientPaint;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 图形验证码：生成图片 + 服务端保存答案（内存，带 TTL，一次性使用）。
 *
 * <p>要点：
 * <ul>
 *   <li>答案不能回传给前端，否则等于没有验证码</li>
 *   <li>必须一次性消费，验证失败也作废，防止同一张图反复撞</li>
 *   <li>字符集去掉 0O1I 这类易混字符</li>
 * </ul>
 */
@Service
public class CaptchaService {

    private static final char[] CHARS = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ".toCharArray();
    private static final int WIDTH = 120;
    private static final int HEIGHT = 40;

    private final Map<String, Entry> store = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();
    private final CaptchaProperties properties;

    public CaptchaService(CaptchaProperties properties) {
        this.properties = properties;
    }

    /** 生成一张新验证码，同时把答案留在服务端 */
    public Issued issue() {
        purgeIfNeeded();
        String code = randomCode();
        String captchaId = UUID.randomUUID().toString();
        store.put(captchaId, new Entry(code, Instant.now().plusSeconds(properties.getTtlSeconds())));
        return new Issued(new Captcha(captchaId, render(code), properties.getTtlSeconds()), code);
    }

    /**
     * 校验并立即作废。无论成功失败，这个 captchaId 都不能再用第二次。
     */
    public boolean verify(String captchaId, String input) {
        if (captchaId == null || input == null || input.isBlank()) {
            return false;
        }
        Entry entry = store.remove(captchaId);
        if (entry == null) {
            return false;
        }
        if (entry.expireAt().isBefore(Instant.now())) {
            return false;
        }
        return entry.code().equalsIgnoreCase(input.trim());
    }

    private String randomCode() {
        StringBuilder sb = new StringBuilder(properties.getLength());
        for (int i = 0; i < properties.getLength(); i++) {
            sb.append(CHARS[random.nextInt(CHARS.length)]);
        }
        return sb.toString();
    }

    private void purgeIfNeeded() {
        if (store.size() < 200) {
            return;
        }
        Instant now = Instant.now();
        store.entrySet().removeIf(e -> e.getValue().expireAt().isBefore(now));
    }

    private String render(String code) {
        BufferedImage image = new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);

        g.setPaint(new GradientPaint(0, 0, new Color(240, 247, 255), WIDTH, HEIGHT, new Color(255, 251, 240)));
        g.fillRect(0, 0, WIDTH, HEIGHT);

        // 干扰线
        g.setStroke(new BasicStroke(1.4f));
        for (int i = 0; i < 6; i++) {
            g.setColor(randomColor(140, 210));
            g.drawLine(random.nextInt(WIDTH), random.nextInt(HEIGHT), random.nextInt(WIDTH), random.nextInt(HEIGHT));
        }

        // 字符：随机字号 + 轻微旋转
        int step = (WIDTH - 20) / code.length();
        for (int i = 0; i < code.length(); i++) {
            var old = g.getTransform();
            int x = 12 + i * step;
            g.rotate((random.nextDouble() - 0.5) * 0.5, x + 8, 26);
            g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 23 + random.nextInt(5)));
            g.setColor(randomColor(20, 110));
            g.drawString(String.valueOf(code.charAt(i)), x, 31);
            g.setTransform(old);
        }

        // 噪点
        g.setComposite(AlphaComposite.getInstance(AlphaComposite.SRC_OVER, 0.45f));
        for (int i = 0; i < 60; i++) {
            g.setColor(randomColor(80, 200));
            g.fillRect(random.nextInt(WIDTH), random.nextInt(HEIGHT), 1 + random.nextInt(2), 1 + random.nextInt(2));
        }
        g.dispose();

        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            ImageIO.write(image, "png", out);
            return Base64.getEncoder().encodeToString(out.toByteArray());
        } catch (IOException e) {
            throw new IllegalStateException("验证码图片生成失败", e);
        }
    }

    private Color randomColor(int min, int max) {
        int range = max - min;
        return new Color(min + random.nextInt(range), min + random.nextInt(range), min + random.nextInt(range));
    }

    private record Entry(String code, Instant expireAt) {
    }

    /** 内部用：把答案一起带出来（仅测试/日志使用，不要下发给前端） */
    public record Issued(Captcha captcha, String code) {
    }
}
