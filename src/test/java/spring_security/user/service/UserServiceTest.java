package spring_security.user.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import spring_security.common.constants.DelYn;
import spring_security.common.exception.ApiException;
import spring_security.common.exception.ErrorCode;
import spring_security.mail.MailboxPasswordCipher;
import spring_security.mailcow.MailcowClient;
import spring_security.user.domain.AuthProvider;
import spring_security.user.domain.SysUser;
import spring_security.user.domain.UserStatus;
import spring_security.user.repository.SysUserQueryRepository;
import spring_security.user.repository.SysUserRepository;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserServiceTest {

  @Mock
  private SysUserQueryRepository sysUserQueryRepository;

  @Mock
  private SysUserRepository sysUserRepository;

  @Mock
  private MailcowClient mailcowClient;

  @Mock
  private org.springframework.security.crypto.password.PasswordEncoder passwordEncoder;

  @Mock
  private MailboxPasswordCipher mailboxPasswordCipher;

  private UserService userService;

  @BeforeEach
  void setUp() {
    userService = new UserService(
            sysUserQueryRepository, sysUserRepository, mailcowClient, passwordEncoder, mailboxPasswordCipher);
  }

  @Test
  void withdraw_deletesMailboxThenSoftDeletes() {
    SysUser user = SysUser.createLocal("sk4cks", "sk4cks@note.local", "{bcrypt}hash");
    when(sysUserQueryRepository.findByUserId("sk4cks")).thenReturn(Optional.of(user));

    userService.withdraw("sk4cks");

    verify(mailcowClient).deleteMailbox("sk4cks@note.local");
    assertThat(user.getDelYn()).isEqualTo(DelYn.Y);
    assertThat(user.getStatus()).isEqualTo(UserStatus.INACTIVE);
    verify(sysUserRepository).save(user);
  }

  @Test
  void withdraw_doesNotSoftDeleteWhenMailboxDeleteFails() {
    SysUser user = SysUser.createLocal("sk4cks", "sk4cks@note.local", "{bcrypt}hash");
    when(sysUserQueryRepository.findByUserId("sk4cks")).thenReturn(Optional.of(user));
    doThrow(new ApiException(ErrorCode.MAILCOW_ERROR, "Failed to delete mailbox"))
            .when(mailcowClient).deleteMailbox("sk4cks@note.local");

    assertThatThrownBy(() -> userService.withdraw("sk4cks"))
            .isInstanceOf(ApiException.class);

    assertThat(user.getDelYn()).isEqualTo(DelYn.N);
    verify(sysUserRepository, never()).save(user);
  }

  @Test
  void changePassword_updatesMailboxAndHash() {
    SysUser user = SysUser.createLocal("sk4cks", "sk4cks@note.local", "{bcrypt}old");
    when(sysUserQueryRepository.findByUserId("sk4cks")).thenReturn(Optional.of(user));
    when(passwordEncoder.matches("old-pass", "{bcrypt}old")).thenReturn(true);
    when(passwordEncoder.encode("new-pass")).thenReturn("{bcrypt}new");
    when(mailboxPasswordCipher.encrypt("new-pass")).thenReturn("enc-new");

    userService.changePassword("sk4cks", "old-pass", "new-pass");

    verify(mailcowClient).updateMailboxPassword("sk4cks@note.local", "new-pass");
    assertThat(user.getPasswordHash()).isEqualTo("{bcrypt}new");
    assertThat(user.getMailboxPasswordEnc()).isEqualTo("enc-new");
    verify(sysUserRepository).save(user);
  }

  @Test
  void changePassword_rejectsSnsAccount() {
    SysUser user = SysUser.createSocial(
            "sk6cks", "sk6cks@note.local", AuthProvider.GOOGLE, "google-id", "sk6cks@gmail.com");
    when(sysUserQueryRepository.findByUserId("sk6cks")).thenReturn(Optional.of(user));

    assertThatThrownBy(() -> userService.changePassword("sk6cks", "old-pass", "new-pass"))
            .isInstanceOf(ApiException.class)
            .satisfies(ex -> assertThat(((ApiException) ex).getErrorCode()).isEqualTo(ErrorCode.INVALID_REQUEST));

    verify(mailcowClient, never()).updateMailboxPassword(anyString(), anyString());
    verify(sysUserRepository, never()).save(user);
  }
}
