package com.example.securitylab.config;

import com.example.securitylab.jwt.JwtAuthenticationFilter;
import com.example.securitylab.ratelimit.RateLimitFilter;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity   // 打开 @PreAuthorize 支持
public class SecurityConfig {

    /**
     * 业务接口的安全过滤链：stateless + JWT 过滤器 + 限流过滤器。
     *
     * <p>@Order(2)：必须排在 OAuth2 授权服务器链（@Order(1)）后面，
     * 否则 /oauth2/** 会被这条链拦掉。
     */
    @Bean
    @Order(2)
    public SecurityFilterChain securityFilterChain(HttpSecurity http,
                                                   JwtAuthenticationFilter jwtAuthenticationFilter,
                                                   RestAuthenticationEntryPoint authenticationEntryPoint,
                                                   RestAccessDeniedHandler accessDeniedHandler) throws Exception {
        http
                // JWT 放 header 里，不依赖 Cookie，天然没有 CSRF 问题
                .csrf(AbstractHttpConfigurer::disable)
                // 不创建 HttpSession，每次请求都靠 token 自证身份
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        // 测试入口：控制台页面、Swagger UI、OpenAPI 文档
                        .requestMatchers("/", "/index.html", "/favicon.ico").permitAll()
                        .requestMatchers("/swagger-ui.html", "/swagger-ui/**", "/v3/api-docs/**", "/webjars/**").permitAll()
                        .requestMatchers("/api/auth/login", "/api/auth/captcha", "/api/public/**").permitAll()
                        // URL 级鉴权：粗粒度角色控制
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        // 细粒度权限控制放在方法上（@PreAuthorize hasAuthority）
                        .anyRequest().authenticated()
                )
                // 401 / 403 都返回 JSON，而不是重定向到登录页
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler)
                )
                // 注意：限流不在这里加。RateLimitFilter 注册成了 Servlet 过滤器（见下面 FilterRegistrationBean），
                // 跑在整条 Security 链之前，洪水请求连 token 都不用解析。
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable);

        return http.build();
    }

    /**
     * JwtAuthenticationFilter 只应该在 Spring Security 链里跑。
     * 不加这个注册器，Spring Boot 会把 Filter Bean 自动注册到整个 Servlet 容器，
     * 结果 /oauth2/token 也会被解析一遍，产生无意义的告警。
     */
    @Bean
    public FilterRegistrationBean<JwtAuthenticationFilter> disableJwtFilterAutoRegistration(JwtAuthenticationFilter filter) {
        FilterRegistrationBean<JwtAuthenticationFilter> registration = new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }

    /**
     * 限流过滤器注册为 Servlet 过滤器：只作用于登录和验证码两个路径，
     * 顺序排在 Spring Security 之前，超限的请求不会走后续任何解析。
     */
    @Bean
    public FilterRegistrationBean<RateLimitFilter> rateLimitFilterRegistration(RateLimitFilter filter) {
        FilterRegistrationBean<RateLimitFilter> registration = new FilterRegistrationBean<>(filter);
        registration.addUrlPatterns("/api/auth/login", "/api/auth/captcha");
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registration;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /**
     * 演示用内存用户。真实项目换成查数据库的 UserDetailsService 即可，其余代码不用改。
     * 密码用 BCrypt 加密存，登录时由 DaoAuthenticationProvider 比对。
     *
     * <ul>
     *   <li>alice：普通用户，能看订单不能下单</li>
     *   <li>bob：管理员，全权限</li>
     *   <li>auditor：审计员，能看审计日志但不能碰订单/用户管理</li>
     * </ul>
     */
    @Bean
    public UserDetailsService userDetailsService(PasswordEncoder passwordEncoder) {
        UserDetails alice = User.withUsername("alice")
                .password(passwordEncoder.encode("alice123"))
                .roles("USER")
                .build();

        UserDetails bob = User.withUsername("bob")
                .password(passwordEncoder.encode("admin123"))
                .roles("USER", "ADMIN")
                .build();

        UserDetails auditor = User.withUsername("auditor")
                .password(passwordEncoder.encode("audit123"))
                .roles("AUDITOR")
                .build();

        return new InMemoryUserDetailsManager(alice, bob, auditor);
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }
}
