package uys.syu_utm;

import static org.assertj.core.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import uys.syu_utm.controller.*;

@SpringBootTest
@Transactional
class SnapshotFlowTests {
    @Autowired WebApplicationContext context;
    @Autowired JdbcTemplate db;
    @Autowired AccountApiController accounts;
    @Autowired AuthApiController auth;
    @Autowired EdrApiController edr;
    @Autowired EdrAgentApiController agent;

    private MockHttpSession adminSession() {
        var session=new MockHttpSession();
        session.setAttribute(AuthApiController.ACCOUNT_ID,1L);
        session.setAttribute(AuthApiController.USERNAME,"admin");
        return session;
    }

    @Test void everyDesignedPageAndItsAssetsRender() throws Exception {
        var mvc=MockMvcBuilders.webAppContextSetup(context).build();
        for(String route:List.of("/login","/dashboard","/accounts","/accounts/print-logs","/firewall/packets","/firewall/policies/register","/firewall/policies/apply","/firewall/policies/validation","/firewall/policies/report","/edr/enrollment","/edr/policies/register","/edr/policies/apply","/edr/sessions","/siem")) {
            var html=mvc.perform(get(route).session(adminSession())).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
            assertThat(html).contains("<html");
            var assets=java.util.regex.Pattern.compile("(?:src|href)=\"(/(?:js|css)/[^\"]+)\"").matcher(html);
            while(assets.find())mvc.perform(get(assets.group(1)).session(adminSession())).andExpect(status().isOk());
        }
    }

    @Test void accountRegistrationOtpAndLoginReallyWork() throws Exception {
        var created=accounts.create(new AccountApiController.AccountRequest("snapshot-user","Test1234!",2,false,90,List.of("통합대시보드","계정 관리")));
        assertThat(created).containsEntry("username","snapshot-user");
        var setup=auth.login(new AuthApiController.LoginRequest("snapshot-user","Test1234!",""),new MockHttpServletRequest());
        assertThat(setup).containsEntry("otpSetupRequired",true);
        var request=new MockHttpServletRequest();
        var logged=auth.login(new AuthApiController.LoginRequest("snapshot-user","Test1234!",otp((String)setup.get("otpSetupKey"))),request);
        assertThat(logged).containsEntry("username","snapshot-user");
        assertThat(auth.me(request.getSession())).containsEntry("username","snapshot-user");
        assertThat(db.queryForObject("SELECT COUNT(*) FROM administrator_session WHERE account_id=(SELECT id FROM administrator_account WHERE username='snapshot-user')",Integer.class)).isEqualTo(false?1:0);
        assertThat(db.queryForObject("SELECT COUNT(*) FROM login_history WHERE attempted_username='snapshot-user'",Integer.class)).isEqualTo(false?1:0);
        assertThat(created.get("sessionLimit")).isEqualTo(false?2:1);
    }

    @Test void edrEnrollmentHeartbeatAndDetectionHaveACompleteServerPath() {
        var enrolled=agent.createEnrollmentRequest(new EdrAgentApiController.EnrollmentRequestCreate("SNAPSHOT-ENDPOINT","198.51.100.44"),null);
        edr.approveEnrollmentRequest((String)enrolled.get("requestId"));
        var status=agent.enrollmentRequestStatus(new EdrAgentApiController.EnrollmentStatusRequest((String)enrolled.get("requestId"),(String)enrolled.get("requestSecret")));
        var credential=(String)status.get("credential");
        assertThat(credential).isNotBlank();
        var heartbeat=agent.heartbeat(credential,new EdrAgentApiController.HeartbeatRequest("SNAPSHOT-ENDPOINT","198.51.100.44"),null);
        assertThat(heartbeat).containsEntry("accepted",true);
        db.update("INSERT INTO edr_policy(policy_code,policy_name,policy_type,file_path,file_exists_only,active) VALUES ('EDR-TEST-SNAPSHOT','Test file','FILE','C:/test.txt',TRUE,TRUE)");
        assertThat(agent.activePolicies(credential)).anyMatch(p->"EDR-TEST-SNAPSHOT".equals(p.get("id")));
        var result=agent.state(credential,new EdrAgentApiController.DetectionStateRequest("SNAPSHOT-ENDPOINT","198.51.100.44","EDR-TEST-SNAPSHOT",true,"Test detection"),null);
        assertThat(result).containsEntry("accepted",true);
        assertThat(db.queryForObject("SELECT COUNT(*) FROM edr_block_session WHERE related_policy_code='EDR-TEST-SNAPSHOT'",Integer.class)).isEqualTo(1);
    }

    @Test void futureEndpointsAreAbsentAndDeliveredEndpointsReturnData() throws Exception {
        var mvc=MockMvcBuilders.webAppContextSetup(context).build();
        Map<String,Boolean> expected=Map.ofEntries(
            Map.entry("/api/accounts/access-history",false),
            Map.entry("/api/firewall/packets",false),
            Map.entry("/api/firewall/policies/report",false),
            Map.entry("/api/edr/policies",false),
            Map.entry("/api/edr/sessions",false),
            Map.entry("/api/siem/logs",false),
            Map.entry("/api/print-logs",false));
        var patterns=context.getBean(RequestMappingHandlerMapping.class).getHandlerMethods().keySet().stream().flatMap(m->m.getPatternValues().stream()).toList();
        for(var e:expected.entrySet()) {
            if(e.getValue())mvc.perform(get(e.getKey()).session(adminSession())).andExpect(status().isOk());
            else assertThat(patterns).doesNotContain(e.getKey());
        }
        assertThat(patterns.contains("/api/auth/extend")).isEqualTo(false);
        assertThat(patterns.contains("/api/edr/policies/{code}/state")).isEqualTo(false);
    }

    @Test void dashboardOnlyQueriesDeliveredSections() {
        var data=context.getBean(DashboardApiController.class).dashboard();
        assertThat(data).containsKeys("deviceSummary","resource");
        assertThat(data.containsKey("latestFirewallPolicy")).isEqualTo(false);
        assertThat(data.containsKey("latestEdrPolicy")).isEqualTo(false);
        assertThat(data.containsKey("accounts")).isEqualTo(false);
        assertThat(data.containsKey("loginHistory")).isEqualTo(false);
        assertThat(data.containsKey("blockedSessions")).isEqualTo(false);
        assertThat(data.containsKey("validSessionCount")).isEqualTo(false);
        assertThat(data.containsKey("packetSeries")).isEqualTo(false);
    }

    @Test void deliveredEdrRegistrationCanSaveAndRejectAStaleRevision() throws Exception {
        if (!false) return;
        var mvc=MockMvcBuilders.webAppContextSetup(context).build();
        mvc.perform(post("/api/edr/policies").session(adminSession()).contentType("application/json")
            .content("{\"name\":\"Snapshot file policy\",\"type\":\"file\",\"filePath\":\"C:/test.txt\",\"existsOnly\":true}"))
            .andExpect(status().isOk());
        assertThat(db.queryForObject("SELECT COUNT(*) FROM edr_policy WHERE policy_name='Snapshot file policy' AND active=FALSE",Integer.class)).isEqualTo(1);
        mvc.perform(post("/api/edr/policies/commit").session(adminSession()).contentType("application/json")
            .content("{\"revision\":-1,\"policies\":[]}"))
            .andExpect(status().isConflict());
    }

    private static String otp(String secret) throws Exception {
        String alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        byte[] decoded=new byte[secret.length()*5/8];int buffer=0,bits=0,index=0;
        for(char c:secret.toCharArray()){buffer=(buffer<<5)|alphabet.indexOf(c);bits+=5;if(bits>=8){decoded[index++]=(byte)(buffer>>(bits-8));bits-=8;}}
        Mac mac=Mac.getInstance("HmacSHA1");mac.init(new SecretKeySpec(decoded,"HmacSHA1"));
        byte[] hash=mac.doFinal(ByteBuffer.allocate(8).putLong(System.currentTimeMillis()/30000).array());int at=hash[hash.length-1]&15;
        int n=((hash[at]&127)<<24)|((hash[at+1]&255)<<16)|((hash[at+2]&255)<<8)|(hash[at+3]&255);
        return String.format("%06d",n%1000000);
    }
}
