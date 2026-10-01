package uys.syu_utm;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.mock.web.MockHttpSession;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
@SpringBootTest
class WeeklySnapshotTests {
    @Autowired WebApplicationContext context;
    @Test void rendersDeliveredPagesAndExcludesFutureApis() throws Exception {
        var mvc = MockMvcBuilders.webAppContextSetup(context).build();
        var session = new MockHttpSession();
        session.setAttribute("authenticatedAccountId", 1L);
        session.setAttribute("authenticatedUsername", "admin");
        for (String route : new String[]{"/dashboard"}) {
            String html = mvc.perform(get(route).session(session)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
            assertThat(html).contains("<html");
            var assets = java.util.regex.Pattern.compile("(?:src|href)=\"(/(?:js|css)/[^\"]+)\"").matcher(html);
            while (assets.find()) mvc.perform(get(assets.group(1)).session(session)).andExpect(status().isOk());
        }
        var patterns = context.getBean(RequestMappingHandlerMapping.class).getHandlerMethods().keySet().stream().flatMap(m -> m.getPatternValues().stream()).toList();
        assertThat(patterns).noneMatch(p -> p.startsWith("/api/accounts"));
        assertThat(patterns).noneMatch(p -> p.startsWith("/api/auth"));
        assertThat(patterns).noneMatch(p -> p.startsWith("/api/firewall"));
        assertThat(patterns).noneMatch(p -> p.startsWith("/api/edr"));
        assertThat(patterns).noneMatch(p -> p.startsWith("/api/siem"));
        assertThat(patterns).noneMatch(p -> p.startsWith("/api/print-logs"));
        assertThat(patterns).doesNotContain("/api/auth/extend");
        assertThat(patterns).doesNotContain("/api/accounts/access-history");
        assertThat(patterns).doesNotContain("/api/firewall/packets");
        assertThat(patterns).doesNotContain("/api/firewall/policies/report");
        assertThat(patterns).doesNotContain("/api/edr/policies/{code}/state");
        assertThat(patterns).doesNotContain("/api/edr/sessions");
        assertThat(patterns).doesNotContain("/api/edr/agent/states");

    }
}
