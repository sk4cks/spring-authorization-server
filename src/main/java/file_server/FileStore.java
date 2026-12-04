package file_server;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Pattern;

/** 파일 서버 디스크의 파일 저장·조회·삭제. */
@Component
public class FileStore {

    private static final Pattern FILE_NAME = Pattern.compile("^[A-Za-z0-9_]+\\.(jpg|png|webp)$");

    private final Path root;

    public FileStore(@Value("${file-server.dir:/var/note/files}") String dir) {
        this.root = Path.of(dir).toAbsolutePath().normalize();
    }

    /** 허용 파일 이름인지 확인. */
    public boolean allowed(String filename) {
        return StringUtils.hasText(filename) && FILE_NAME.matcher(filename).matches();
    }

    /** 파일 저장. */
    public void write(String filename, byte[] bytes) throws IOException {

        Path path = file(filename);

        Files.createDirectories(path.getParent());
        Files.write(path, bytes);
    }

    /** 파일 조회. 없으면 null. */
    public byte[] read(String filename) throws IOException {

        Path path = file(filename);

        if (!Files.isRegularFile(path)) {
            return null;
        }

        return Files.readAllBytes(path);
    }

    /** 파일 삭제. 없으면 통과. */
    public void delete(String filename) throws IOException {

        Files.deleteIfExists(file(filename));
    }

    /** profile-image 안의 파일만 반환. 경로 이탈이면 예외. */
    private Path file(String filename) {

        Path profileDir = root.resolve("profile-image").normalize();
        Path path = profileDir.resolve(filename).normalize();

        if (!path.startsWith(profileDir)) {
            throw new IllegalArgumentException("invalid filename");
        }

        return path;
    }
}
