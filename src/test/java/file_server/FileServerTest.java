package file_server;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(classes = FileServerApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("file-server")
class FileServerTest {

    @TempDir
    static Path dir;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) {
        registry.add("file-server.dir", () -> dir.toString());
        registry.add("app.internal-api-key", () -> "test-key");
    }

    @Autowired
    private TestRestTemplate rest;

    @Test
    void healthIsOpenAndFilesNeedApiKey() {
        assertThat(rest.getForEntity("/health", Void.class).getStatusCode()).isEqualTo(HttpStatus.OK);

        byte[] body = new byte[] {1, 2, 3};
        ResponseEntity<Void> denied = rest.exchange(
                "/files/profile-image/sk4cks.jpg", HttpMethod.PUT, new HttpEntity<>(body), Void.class);
        assertThat(denied.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);

        HttpHeaders headers = new HttpHeaders();
        headers.set("X-Internal-Api-Key", "test-key");
        headers.setContentType(MediaType.IMAGE_JPEG);
        ResponseEntity<Void> saved = rest.exchange(
                "/files/profile-image/sk4cks.jpg", HttpMethod.PUT, new HttpEntity<>(body, headers), Void.class);
        assertThat(saved.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(dir.resolve("profile-image/sk4cks.jpg")).isRegularFile();

        ResponseEntity<byte[]> read = rest.exchange(
                "/files/profile-image/sk4cks.jpg", HttpMethod.GET, new HttpEntity<>(headers), byte[].class);
        assertThat(read.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(read.getBody()).containsExactly(1, 2, 3);
    }
}
