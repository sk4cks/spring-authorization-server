package file_server;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;

/** 프로필 사진 파일 저장·조회·삭제. */
@RestController
public class FileController {

    private static final int MAX_BYTES = 200_000;

    private final FileStore fileStore;

    public FileController(FileStore fileStore) {
        this.fileStore = fileStore;
    }

    /** 준비 확인. */
    @GetMapping("/health")
    public ResponseEntity<Void> health() {
        return ResponseEntity.ok().build();
    }

    /** 파일 조회. */
    @GetMapping("/files/profile-image/{filename:.+}")
    public ResponseEntity<byte[]> read(@PathVariable String filename) throws IOException {

        if (!fileStore.allowed(filename)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }

        byte[] bytes = fileStore.read(filename);

        if (bytes == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }

        return ResponseEntity.ok().contentType(mediaType(filename)).body(bytes);
    }

    /** 파일 저장. */
    @PutMapping("/files/profile-image/{filename:.+}")
    public ResponseEntity<Void> write(@PathVariable String filename, @RequestBody byte[] body) throws IOException {

        if (!fileStore.allowed(filename) || body == null || body.length == 0 || body.length > MAX_BYTES) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }

        fileStore.write(filename, body);

        return ResponseEntity.noContent().build();
    }

    /** 파일 삭제. */
    @DeleteMapping("/files/profile-image/{filename:.+}")
    public ResponseEntity<Void> delete(@PathVariable String filename) throws IOException {

        if (!fileStore.allowed(filename)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }

        fileStore.delete(filename);

        return ResponseEntity.noContent().build();
    }

    /** 파일 확장자로 응답 타입 결정. */
    private MediaType mediaType(String filename) {

        String ext = filename.substring(filename.lastIndexOf('.') + 1);

        if ("png".equals(ext)) {
            return MediaType.IMAGE_PNG;
        }

        if ("webp".equals(ext)) {
            return MediaType.parseMediaType("image/webp");
        }

        return MediaType.IMAGE_JPEG;
    }
}
