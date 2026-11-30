package spring_security.mailcow;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;
import spring_security.common.exception.ApiException;
import spring_security.common.exception.ErrorCode;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class MailcowClientTest {

  private RestTemplate restTemplate;
  private MockRestServiceServer server;
  private MailcowClient mailcowClient;

  @BeforeEach
  void setUp() {
    restTemplate = new RestTemplate();
    server = MockRestServiceServer.createServer(restTemplate);
    mailcowClient = new MailcowClient(
            restTemplate,
            new MailcowProperties(true, "https://mail.local:8443", "api-key", null, 0, null, 0));
  }

  @Test
  void deleteMailbox_postsAddress() {
    server.expect(requestTo("https://mail.local:8443/api/v1/delete/mailbox"))
            .andExpect(method(HttpMethod.POST))
            .andExpect(header("X-API-Key", "api-key"))
            .andExpect(content().json("[\"sk4cks@note.local\"]"))
            .andRespond(withSuccess(
                    "[{\"type\":\"success\",\"msg\":[\"mailbox_removed\",\"sk4cks@note.local\"]}]",
                    MediaType.APPLICATION_JSON));

    mailcowClient.deleteMailbox("sk4cks@note.local");

    server.verify();
  }

  @Test
  void deleteMailbox_ignoresAlreadyDeleted() {
    server.expect(requestTo("https://mail.local:8443/api/v1/delete/mailbox"))
            .andRespond(withSuccess(
                    "[{\"type\":\"danger\",\"msg\":\"access_denied\"}]",
                    MediaType.APPLICATION_JSON));

    mailcowClient.deleteMailbox("sk4cks@note.local");

    server.verify();
  }

  @Test
  void updateMailboxPassword_postsNewPassword() {
    server.expect(requestTo("https://mail.local:8443/api/v1/edit/mailbox"))
            .andExpect(method(HttpMethod.POST))
            .andExpect(header("X-API-Key", "api-key"))
            .andExpect(content().json("""
                    {"items":["sk4cks@note.local"],"attr":{"password":"new-pass","password2":"new-pass"}}
                    """))
            .andRespond(withSuccess(
                    "[{\"type\":\"success\",\"msg\":[\"mailbox_modified\",\"sk4cks@note.local\"]}]",
                    MediaType.APPLICATION_JSON));

    mailcowClient.updateMailboxPassword("sk4cks@note.local", "new-pass");

    server.verify();
  }

  @Test
  void deleteMailbox_throwsWhenMailcowRejects() {
    server.expect(requestTo("https://mail.local:8443/api/v1/delete/mailbox"))
            .andRespond(withSuccess(
                    "[{\"type\":\"danger\",\"msg\":[\"mailbox_delete_failed\"]}]",
                    MediaType.APPLICATION_JSON));

    assertThatThrownBy(() -> mailcowClient.deleteMailbox("sk4cks@note.local"))
            .isInstanceOf(ApiException.class)
            .satisfies(ex -> org.assertj.core.api.Assertions.assertThat(((ApiException) ex).getErrorCode())
                    .isEqualTo(ErrorCode.MAILCOW_ERROR));
  }
}
