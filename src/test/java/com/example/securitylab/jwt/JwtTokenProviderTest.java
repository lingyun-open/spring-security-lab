package com.example.securitylab.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtTokenProviderTest {

    private static final String SECRET = "unit-test-secret-key-0123456789-abcdefghij";

    private JwtTokenProvider newProvider() {
        JwtProperties props = new JwtProperties();
        props.setSecret(SECRET);
        props.setIssuer("security-lab-test");
        props.setExpirationSeconds(60);
        return new JwtTokenProvider(props);
    }

    @Test
    void 签发后能正确解析出用户与角色() {
        JwtTokenProvider provider = newProvider();

        String token = provider.createToken("alice", List.of("ROLE_USER"));

        Claims claims = provider.parse(token);
        assertThat(claims.getSubject()).isEqualTo("alice");
        assertThat(claims.getIssuer()).isEqualTo("security-lab-test");
        assertThat(provider.extractRoles(claims)).containsExactly("ROLE_USER");
        assertThat(token.split("\\.")).hasSize(3);
    }

    @Test
    void 过期token会抛ExpiredJwtException() throws InterruptedException {
        JwtTokenProvider provider = newProvider();
        String token = provider.createToken("alice", List.of("ROLE_USER"), 1);

        Thread.sleep(1300);

        assertThatThrownBy(() -> provider.parse(token)).isInstanceOf(ExpiredJwtException.class);
    }

    @Test
    void 篡改payload会导致验签失败() {
        JwtTokenProvider provider = newProvider();
        String token = provider.createToken("alice", List.of("ROLE_USER"));

        String[] parts = token.split("\\.");
        char first = parts[1].charAt(0);
        char changed = first == 'a' ? 'b' : 'a';
        String tampered = parts[0] + "." + changed + parts[1].substring(1) + "." + parts[2];

        assertThatThrownBy(() -> provider.parse(tampered)).isInstanceOf(JwtException.class);
    }

    @Test
    void 换一个密钥签发的token验签失败() {
        JwtTokenProvider provider = newProvider();
        String token = provider.createToken("alice", List.of("ROLE_USER"));

        JwtProperties other = new JwtProperties();
        other.setSecret("another-secret-key-0123456789-abcdefghijklmn");
        other.setIssuer("security-lab-test");
        JwtTokenProvider anotherProvider = new JwtTokenProvider(other);

        assertThatThrownBy(() -> anotherProvider.parse(token)).isInstanceOf(JwtException.class);
    }

    @Test
    void 密钥过短直接启动失败() {
        JwtProperties props = new JwtProperties();
        props.setSecret("too-short");

        assertThatThrownBy(() -> new JwtTokenProvider(props))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("32 字节");
    }
}
