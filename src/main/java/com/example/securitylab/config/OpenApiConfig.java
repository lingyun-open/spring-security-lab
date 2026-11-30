package com.example.securitylab.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Swagger UI 配置：右上角 Authorize 里粘贴 accessToken 原文即可，
 * Swagger 会自动拼成 "Authorization: Bearer xxx"。
 */
@Configuration
public class OpenApiConfig {

    private static final String SCHEME_NAME = "bearerAuth";

    @Bean
    public OpenAPI jwtDemoOpenAPI() {
        SecurityScheme bearer = new SecurityScheme()
                .name(SCHEME_NAME)
                .type(SecurityScheme.Type.HTTP)
                .scheme("bearer")
                .bearerFormat("JWT")
                .description("粘贴 /api/auth/login 返回的 accessToken 原文（不要自己加 Bearer 前缀）");

        return new OpenAPI()
                .info(new Info()
                        .title("Spring Security Lab API")
                        .version("1.0.0")
                        .description("""
                                使用顺序：
                                1. 调 POST /api/auth/login（alice/alice123 或 bob/admin123）拿到 accessToken
                                2. 点右上角 Authorize，粘贴 token
                                3. 再调任意受保护接口

                                注意：token 里的 roles 是 ROLE_USER / ROLE_ADMIN，hasRole('ADMIN') 只认后者。
                                """))
                .components(new Components().addSecuritySchemes(SCHEME_NAME, bearer))
                .addSecurityItem(new SecurityRequirement().addList(SCHEME_NAME));
    }
}
