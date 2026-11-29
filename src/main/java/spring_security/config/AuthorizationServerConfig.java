package spring_security.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.util.StringUtils;
import spring_security.auth.oauth.OAuthLoginAttributes;
import spring_security.user.domain.AuthProvider;
import spring_security.user.repository.SysUserQueryRepository;

import java.util.Optional;

/**
 * /oauth2/authorize, /oauth2/token, OIDC용 필터 체인.
 * 아이디/비밀번호 로그인은 {@link DefaultSecurityConfig}.
 */
@Configuration
public class AuthorizationServerConfig {

    /** /oauth2/authorize, /oauth2/token 필터 체인. */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);

        // 미인증 시 401 대신 로그인 페이지로 redirect (authorize 플로우)
        http.exceptionHandling(exception -> exception
                .authenticationEntryPoint(new LoginUrlAuthenticationEntryPoint("/login")));

        http.getConfigurer(OAuth2AuthorizationServerConfigurer.class)
                .oidc(Customizer.withDefaults());

        return http.build();
    }

    /** SNS provider/externalId가 있으면 JWT sns_* 클레임에 추가. 가입된 계정이면 sub는 userId. */
    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> jwtCustomizer(SysUserQueryRepository users) {
        return context -> {
            // SNS: OAuthLoginSuccessHandler가 저장한 principalName (nickname/email)
            // principal.getName()은 OAuth2User의 id라 카카오 숫자 id가 들어감
            String name = context.getAuthorization().getPrincipalName();
            if (!StringUtils.hasText(name)) {
                name = context.getPrincipal().getName();
            }

            OAuth2Authorization authorization = context.getAuthorization();
            if (authorization != null) {
                // SNS 로그인 때 저장해 둔 provider/externalId가 있으면 JWT에 추가.
                String snsProvider = authorization.getAttribute(OAuthLoginAttributes.SNS_PROVIDER);
                String snsExternalId = authorization.getAttribute(OAuthLoginAttributes.SNS_EXTERNAL_ID);

                if (StringUtils.hasText(snsProvider) && StringUtils.hasText(snsExternalId)) {
                    context.getClaims().claim("sns_provider", snsProvider);
                    context.getClaims().claim("sns_external_id", snsExternalId);

                    String snsEmail = authorization.getAttribute(OAuthLoginAttributes.SNS_EXTERNAL_EMAIL);
                    if (StringUtils.hasText(snsEmail)) {
                        context.getClaims().claim("sns_external_email", snsEmail);
                    }

                    // 이미 고른 아이디가 있으면 메일함 조회 키를 그 userId로 바꿈.
                    name = registeredUserId(users, snsProvider, snsExternalId).orElse(name);
                }
            }

            context.getClaims().subject(name);
            context.getClaims().claim("preferred_username", name);
        };
    }

    /** 가입된 SNS 계정의 userId. 첫 로그인이면 비어 있음. */
    private Optional<String> registeredUserId(
            SysUserQueryRepository users, String snsProvider, String snsExternalId) {

        AuthProvider provider;

        try {
            provider = AuthProvider.valueOf(snsProvider.trim().toUpperCase());

        } catch (IllegalArgumentException ex) {
            return Optional.empty();
        }

        return users.findByAuthProviderAndExternalId(provider, snsExternalId)
                .filter(user -> user.isActive())
                .map(user -> user.getUserId());
    }
}
