package spring_security.user.controller;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import spring_security.user.dto.MailboxCredentialsResponse;
import spring_security.user.dto.PasswordChangeRequest;
import spring_security.user.dto.UserResponse;
import spring_security.user.service.UserMailboxService;
import spring_security.user.service.UserService;

/**
 * BFF 전용 유저 조회·메일함·탈퇴. {@code X-Internal-Api-Key} 필요.
 */
@RestController
@RequestMapping("/auth/users")
@RequiredArgsConstructor
public class UserInternalController {

    private final UserService userService;
    private final UserMailboxService userMailboxService;

    /** BFF 전용 — SYS_USER 조회 (비밀번호 미포함). API key: InternalApiKeyInterceptor */
    @GetMapping("/{userId}")
    public ResponseEntity<UserResponse> getUser(@PathVariable String userId) {
        return ResponseEntity.ok(userService.findByUserId(userId));
    }

    /** BFF 전용 — IMAP/SMTP 메일함 자격 (평문 password 포함) */
    @GetMapping("/{userId}/mailbox")
    public ResponseEntity<MailboxCredentialsResponse> getMailbox(@PathVariable String userId) {
        return ResponseEntity.ok(userMailboxService.getMailbox(userId));
    }

    /** BFF 전용 — 로컬 비밀번호와 메일함 비밀번호 변경 */
    @PostMapping("/{userId}/password")
    public ResponseEntity<Void> changePassword(
            @PathVariable String userId, @Valid @RequestBody PasswordChangeRequest request) {
        userService.changePassword(userId, request.currentPassword(), request.newPassword());

        return ResponseEntity.noContent().build();
    }

    /** BFF 전용 — 메일함 삭제 후 회원 탈퇴 */
    @PostMapping("/{userId}/withdraw")
    public ResponseEntity<Void> withdraw(@PathVariable String userId) {
        userService.withdraw(userId);

        // 본문 없이 204.
        return ResponseEntity.noContent().build();
    }
}
