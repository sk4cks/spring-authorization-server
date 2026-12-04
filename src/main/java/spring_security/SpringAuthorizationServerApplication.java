package spring_security;

import file_server.FileServerApplication;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class SpringAuthorizationServerApplication {

	/** Spring Boot 기동. APP_ROLE=file-server 이면 파일 서버만 기동. */
	public static void main(String[] args) {

		String role = System.getenv("APP_ROLE");

		if ("file-server".equals(role)) {
			SpringApplication application = new SpringApplication(FileServerApplication.class);
			application.setAdditionalProfiles("file-server");
			application.run(args);
			return;
		}

		SpringApplication.run(SpringAuthorizationServerApplication.class, args);
	}

}
