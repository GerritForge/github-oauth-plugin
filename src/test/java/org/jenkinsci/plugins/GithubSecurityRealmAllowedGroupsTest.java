package org.jenkinsci.plugins;

import jenkins.model.Jenkins;
import org.acegisecurity.Authentication;
import org.acegisecurity.BadCredentialsException;
import org.acegisecurity.context.SecurityContextHolder;
import org.acegisecurity.providers.UsernamePasswordAuthenticationToken;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.kohsuke.github.GHMyself;
import org.kohsuke.github.GHOrganization;
import org.kohsuke.github.GHTeam;
import org.kohsuke.github.GitHub;
import org.kohsuke.github.GitHubBuilder;
import org.kohsuke.github.RateLimitHandler;
import org.kohsuke.github.extras.okhttp3.OkHttpGitHubConnector;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import java.io.IOException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

public class GithubSecurityRealmAllowedGroupsTest {

    private static final String TOKEN = "accessToken";
    private static final String API = "https://api.github.com";

    private MockedStatic<Jenkins> mockedJenkins;
    private MockedStatic<GitHubBuilder> mockedGitHubBuilder;
    private GithubSecurityRealm realm;

    @Before
    public void setUp() {
        realm = new GithubSecurityRealm("https://github.com", API, "id", "secret", "read:org,user:email");
        mockedJenkins = Mockito.mockStatic(Jenkins.class);
        mockedGitHubBuilder = Mockito.mockStatic(GitHubBuilder.class);
        Jenkins jenkins = Mockito.mock(Jenkins.class);
        mockedJenkins.when(Jenkins::get).thenReturn(jenkins);
        Mockito.when(jenkins.getSecurityRealm()).thenReturn(realm);
        // SecurityComponents builds remember-me services from the instance secret key
        Mockito.when(jenkins.getSecretKey()).thenReturn("test-secret-key");
    }

    @After
    public void tearDown() {
        GithubAuthenticationToken.clearCaches();
        SecurityContextHolder.clearContext();
        mockedGitHubBuilder.close();
        mockedJenkins.close();
    }

    @Test
    public void unrestrictedRealmAcceptsAnyUser() throws IOException {
        mockGitHubUser("stranger", Map.of());

        assertEquals("stranger", realm.authenticate("stranger", TOKEN).getUsername());
    }

    @Test
    public void teamMemberIsAccepted() throws IOException {
        realm.setAllowedGroups("GerritCodeReview*maintainers");
        mockGitHubUser("alice", Map.of("GerritCodeReview", Set.of("maintainers", "contributors")));

        assertEquals("alice", realm.authenticate("alice", TOKEN).getUsername());
    }

    @Test
    public void matchingIsCaseInsensitiveAndIgnoresBlanks() throws IOException {
        realm.setAllowedGroups(" other-org , gerritcodereview*Maintainers ,");
        mockGitHubUser("alice", Map.of("GerritCodeReview", Set.of("maintainers")));

        assertEquals("alice", realm.authenticate("alice", TOKEN).getUsername());
    }

    @Test
    public void organizationEntryAcceptsAnyOrganizationMember() throws IOException {
        realm.setAllowedGroups("GerritCodeReview");
        mockGitHubUser("bob", Map.of("GerritCodeReview", Set.of()));

        assertEquals("bob", realm.authenticate("bob", TOKEN).getUsername());
    }

    @Test
    public void organizationMemberOutsideAllowedTeamIsRejected() throws IOException {
        realm.setAllowedGroups("GerritCodeReview*maintainers");
        mockGitHubUser("bob", Map.of("GerritCodeReview", Set.of("contributors")));

        assertThrows(BadCredentialsException.class, () -> realm.authenticate("bob", TOKEN));
    }

    @Test
    public void nonMemberIsRejectedOnBasicAuth() throws IOException {
        realm.setAllowedGroups("GerritCodeReview*maintainers");
        mockGitHubUser("stranger", Map.of("SomeOtherOrg", Set.of("maintainers")));
        Authentication basicAuth = new UsernamePasswordAuthenticationToken("stranger", TOKEN);

        assertThrows(BadCredentialsException.class,
                () -> realm.createSecurityComponents().manager.authenticate(basicAuth));
    }

    private void mockGitHubUser(String login, Map<String, Set<String>> teamSlugsByOrg) throws IOException {
        GitHub gh = Mockito.mock(GitHub.class);
        GitHubBuilder builder = Mockito.mock(GitHubBuilder.class);
        mockedGitHubBuilder.when(GitHubBuilder::fromEnvironment).thenReturn(builder);
        Mockito.when(builder.withEndpoint(API)).thenReturn(builder);
        Mockito.when(builder.withOAuthToken(TOKEN)).thenReturn(builder);
        Mockito.when(builder.withRateLimitHandler(RateLimitHandler.FAIL)).thenReturn(builder);
        Mockito.when(builder.withConnector(Mockito.any(OkHttpGitHubConnector.class))).thenReturn(builder);
        Mockito.when(builder.build()).thenReturn(gh);

        GHMyself me = Mockito.mock(GHMyself.class);
        Mockito.when(me.getLogin()).thenReturn(login);
        Mockito.when(gh.getMyself()).thenReturn(me);

        Map<String, GHOrganization> orgs = new HashMap<>();
        Map<String, Set<GHTeam>> teams = new HashMap<>();
        for (Map.Entry<String, Set<String>> entry : teamSlugsByOrg.entrySet()) {
            orgs.put(entry.getKey(), Mockito.mock(GHOrganization.class));
            Set<GHTeam> orgTeams = new HashSet<>();
            for (String slug : entry.getValue()) {
                GHTeam team = Mockito.mock(GHTeam.class);
                Mockito.when(team.getSlug()).thenReturn(slug);
                orgTeams.add(team);
            }
            teams.put(entry.getKey(), orgTeams);
        }
        Mockito.when(gh.getMyOrganizations()).thenReturn(orgs);
        Mockito.when(gh.getMyTeams()).thenReturn(teams);
    }
}
