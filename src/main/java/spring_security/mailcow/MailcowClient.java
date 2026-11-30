package spring_security.mailcow;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;
import spring_security.common.exception.ApiException;
import spring_security.common.exception.ErrorCode;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Mailcow REST API 클라이언트.
 * <p>
 * Compose(로컬·EC2 호스트): {@code https://host:8443} + self-signed trust.
 * {@code app.mail.mailcow.enabled=false} 이면 no-op.
 */
@Component
@EnableConfigurationProperties(MailcowProperties.class)
public class MailcowClient {

    private static final Logger log = LoggerFactory.getLogger(MailcowClient.class);

    private final RestTemplate mailcowRestTemplate;
    private final MailcowProperties properties;

    /** Mailcow base URL과 self-signed RestTemplate 주입. */
    public MailcowClient(
            @Qualifier("mailcowRestTemplate") RestTemplate mailcowRestTemplate,
            MailcowProperties properties) {
        this.mailcowRestTemplate = mailcowRestTemplate;
        this.properties = properties;
    }

    /**
     * 메일함 생성. {@code enabled=false} 이면 no-op.
     *
     * @param localPart  userId (@ 앞)
     * @param domain     note.local
     * @param displayName 표시 이름
     * @param password   메일함 로그인 비밀번호 (IMAP/SMTP)
     */
    public void createMailbox(String localPart, String domain, String displayName, String password) {
        // 로컬 개발에서 Mailcow가 없으면 가입만 통과.
        if (!properties.enabled()) {
            log.debug("Mailcow disabled — skip mailbox create for {}@{}", localPart, domain);

            return;
        }

        if (!StringUtils.hasText(properties.apiKey()) || !StringUtils.hasText(properties.baseUrl())) {
            throw new ApiException(ErrorCode.MAILCOW_ERROR, "Mailcow API is enabled but base-url/api-key missing");
        }

        String url = trimTrailingSlash(properties.baseUrl()) + "/api/v1/add/mailbox";
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.set("X-API-Key", properties.apiKey());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("local_part", localPart);
        body.put("domain", domain);
        body.put("name", StringUtils.hasText(displayName) ? displayName : localPart);
        body.put("password", password);

        // Mailcow는 확인용 password2를 요구. 같은 값을 저장.
        body.put("password2", password);
        body.put("quota", "1024");
        body.put("active", "1");
        body.put("force_pw_update", "0");
        body.put("tls_enforce_in", "0");
        body.put("tls_enforce_out", "0");

        try {
            ResponseEntity<String> response = mailcowRestTemplate.postForEntity(
                    url, new HttpEntity<>(body, headers), String.class);
            String responseBody = response.getBody() != null ? response.getBody() : "";

            // HTTP 2xx여도 type=error/danger 이면 메일함 생성 실패. (한도 초과는 danger)
            if (!response.getStatusCode().is2xxSuccessful()
                    || responseBody.contains("\"type\":\"error\"")
                    || responseBody.contains("\"type\":\"danger\"")) {
                log.error("Mailcow create mailbox failed: status={} body={}", response.getStatusCode(), responseBody);
                throw new ApiException(ErrorCode.MAILCOW_ERROR, "Failed to create mailbox: " + localPart + "@" + domain);
            }

            log.info("Mailcow mailbox created: {}@{}", localPart, domain);

        } catch (RestClientException ex) {
            log.error("Mailcow API call failed for {}@{}", localPart, domain, ex);
            throw new ApiException(ErrorCode.MAILCOW_ERROR, "Mailcow API unavailable: " + ex.getMessage());
        }
    }

    /**
     * 메일함 삭제. {@code enabled=false} 이면 no-op.
     * 없는 메일함은 Mailcow가 access_denied로 돌려주므로 탈퇴 재시도는 통과.
     */
    public void deleteMailbox(String mailAddress) {

        if (!properties.enabled()) {
            log.debug("Mailcow disabled — skip mailbox delete for {}", mailAddress);

            return;
        }

        if (!StringUtils.hasText(mailAddress)) {
            throw new ApiException(ErrorCode.MAILCOW_ERROR, "Mailbox address is missing");
        }

        if (!StringUtils.hasText(properties.apiKey()) || !StringUtils.hasText(properties.baseUrl())) {
            throw new ApiException(ErrorCode.MAILCOW_ERROR, "Mailcow API is enabled but base-url/api-key missing");
        }

        String url = trimTrailingSlash(properties.baseUrl()) + "/api/v1/delete/mailbox";
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.set("X-API-Key", properties.apiKey());

        try {
            ResponseEntity<String> response = mailcowRestTemplate.postForEntity(
                    url, new HttpEntity<>(List.of(mailAddress), headers), String.class);
            String responseBody = response.getBody() != null ? response.getBody() : "";

            // 없는 메일함은 danger/access_denied. 이미 지워진 탈퇴 재시도는 통과.
            if (alreadyDeleted(responseBody)) {
                log.info("Mailcow mailbox already gone: {}", mailAddress);

                return;
            }

            if (!response.getStatusCode().is2xxSuccessful()
                    || responseBody.contains("\"type\":\"error\"")
                    || responseBody.contains("\"type\":\"danger\"")) {
                log.error("Mailcow delete mailbox failed: status={} body={}", response.getStatusCode(), responseBody);
                throw new ApiException(ErrorCode.MAILCOW_ERROR, "Failed to delete mailbox: " + mailAddress);
            }

            log.info("Mailcow mailbox deleted: {}", mailAddress);

        } catch (RestClientException ex) {
            log.error("Mailcow API call failed for {}", mailAddress, ex);
            throw new ApiException(ErrorCode.MAILCOW_ERROR, "Mailcow API unavailable: " + ex.getMessage());
        }
    }

    /** 메일함 비밀번호 변경. {@code enabled=false} 이면 no-op. */
    public void updateMailboxPassword(String mailAddress, String password) {

        if (!properties.enabled()) {
            log.debug("Mailcow disabled — skip mailbox password update for {}", mailAddress);

            return;
        }

        if (!StringUtils.hasText(mailAddress) || !StringUtils.hasText(password)) {
            throw new ApiException(ErrorCode.MAILCOW_ERROR, "Mailbox address or password is missing");
        }

        if (!StringUtils.hasText(properties.apiKey()) || !StringUtils.hasText(properties.baseUrl())) {
            throw new ApiException(ErrorCode.MAILCOW_ERROR, "Mailcow API is enabled but base-url/api-key missing");
        }

        String url = trimTrailingSlash(properties.baseUrl()) + "/api/v1/edit/mailbox";
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.set("X-API-Key", properties.apiKey());

        Map<String, Object> attr = new LinkedHashMap<>();
        attr.put("password", password);
        attr.put("password2", password);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("items", List.of(mailAddress));
        body.put("attr", attr);

        try {
            ResponseEntity<String> response = mailcowRestTemplate.postForEntity(
                    url, new HttpEntity<>(body, headers), String.class);
            String responseBody = response.getBody() != null ? response.getBody() : "";

            if (!response.getStatusCode().is2xxSuccessful()
                    || responseBody.contains("\"type\":\"error\"")
                    || responseBody.contains("\"type\":\"danger\"")) {
                log.error("Mailcow update mailbox password failed: status={} body={}", response.getStatusCode(), responseBody);
                throw new ApiException(ErrorCode.MAILCOW_ERROR, "Failed to update mailbox password: " + mailAddress);
            }

            log.info("Mailcow mailbox password updated: {}", mailAddress);

        } catch (RestClientException ex) {
            log.error("Mailcow API call failed for {}", mailAddress, ex);
            throw new ApiException(ErrorCode.MAILCOW_ERROR, "Mailcow API unavailable: " + ex.getMessage());
        }
    }

    /** Mailcow가 없는 메일함 삭제를 access_denied로 돌려주는지 확인. */
    private static boolean alreadyDeleted(String responseBody) {
        return responseBody.contains("access_denied") || responseBody.contains("mailbox_not_found");
    }

    /** base URL 끝 슬래시 제거. */
    private static String trimTrailingSlash(String baseUrl) {
        if (baseUrl.endsWith("/")) {
            return baseUrl.substring(0, baseUrl.length() - 1);
        }

        return baseUrl;
    }
}
