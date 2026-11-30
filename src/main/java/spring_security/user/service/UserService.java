package spring_security.user.service;

import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import spring_security.common.exception.ApiException;
import spring_security.common.exception.ErrorCode;
import spring_security.mail.MailboxPasswordCipher;
import spring_security.mailcow.MailcowClient;
import spring_security.user.domain.AuthProvider;
import spring_security.user.domain.SysUser;
import spring_security.user.dto.UserResponse;
import spring_security.user.repository.SysUserQueryRepository;
import spring_security.user.repository.SysUserRepository;

/** 로컬 유저 조회·탈퇴 (가입은 {@link UserRegisterService}). */
@Service
@RequiredArgsConstructor
public class UserService {

    private final SysUserQueryRepository sysUserQueryRepository;
    private final SysUserRepository sysUserRepository;
    private final MailcowClient mailcowClient;
    private final PasswordEncoder passwordEncoder;
    private final MailboxPasswordCipher mailboxPasswordCipher;

    /** userId로 사용자 조회. 비밀번호는 응답에서 제외. */
    @Transactional(readOnly = true)
    public UserResponse findByUserId(String userId) {
        // 비밀번호·메일함 암호는 UserResponse에서 제외.
        return sysUserQueryRepository.findByUserId(userId)
                .map(UserResponse::from)
                .orElseThrow(() -> new ApiException(ErrorCode.USER_NOT_FOUND, "User not found: " + userId));
    }

    /** BFF 전용 — 메일함 삭제 후 회원 탈퇴. API key: InternalApiKeyInterceptor */
    @Transactional
    public void withdraw(String userId) {

        SysUser user = sysUserQueryRepository
                .findByUserId(userId)
                .orElseThrow(() -> new ApiException(ErrorCode.USER_NOT_FOUND, "User not found: " + userId));

        // 메일함 삭제가 실패하면 DB 탈퇴는 하지 않음.
        mailcowClient.deleteMailbox(user.getMailAddress());

        // DEL_YN=Y, STATUS=INACTIVE. 로그인·주소록 디렉터리에서 제외.
        user.softDelete(user.getUserSeq());

        // dirty checking으로도 UPDATE 되지만, 명시 save로 커밋 전에 반영 고정.
        sysUserRepository.save(user);
    }

    /** 로컬 계정 비밀번호와 Mailcow 메일함 비밀번호를 함께 변경. */
    @Transactional
    public void changePassword(String userId, String currentPassword, String newPassword) {

        SysUser user = sysUserQueryRepository
                .findByUserId(userId)
                .orElseThrow(() -> new ApiException(ErrorCode.USER_NOT_FOUND, "User not found: " + userId));

        if (user.getAuthProvider() != AuthProvider.LOCAL) {
            throw new ApiException(ErrorCode.INVALID_REQUEST, "SNS 계정은 비밀번호를 바꿀 수 없습니다");
        }

        if (!StringUtils.hasText(newPassword) || newPassword.length() < 4 || newPassword.length() > 100) {
            throw new ApiException(ErrorCode.INVALID_REQUEST, "비밀번호는 4자 이상 100자 이하여야 합니다");
        }

        if (!StringUtils.hasText(user.getPasswordHash())
                || !passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw new ApiException(ErrorCode.INVALID_CREDENTIALS, "현재 비밀번호가 올바르지 않습니다");
        }

        // Mailcow 변경이 실패하면 DB 비밀번호는 그대로.
        mailcowClient.updateMailboxPassword(user.getMailAddress(), newPassword);
        user.changePassword(passwordEncoder.encode(newPassword), mailboxPasswordCipher.encrypt(newPassword));
        sysUserRepository.save(user);
    }
}
