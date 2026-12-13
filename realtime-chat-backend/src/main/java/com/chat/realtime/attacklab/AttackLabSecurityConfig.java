package com.chat.realtime.attacklab;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

/**
 * Lets a browser open the dashboard page. A browser cannot attach a JWT to a typed address, and the
 * page's own login form is what obtains one. The page is static and holds no data: every API it
 * calls is still covered by the main filter chain and requires the JWT.
 */
@Configuration
@AttackLabOnly
public class AttackLabSecurityConfig {

    @Bean
    @Order(1)
    public SecurityFilterChain attackLabDashboardPage(HttpSecurity http) throws Exception {
        http
            .securityMatcher(PathPatternRequestMatcher.withDefaults()
                    .matcher(HttpMethod.GET, "/api/attack-lab/dashboard"))
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .headers(h -> h.contentSecurityPolicy(csp -> csp.policyDirectives(
                    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                            + "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")));
        return http.build();
    }
}
