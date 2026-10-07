package uys.syu_utm.controller;

import org.springframework.stereotype.Controller;
import org.springframework.http.HttpStatus;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseStatus;

@Controller
public class ViewController {

    @GetMapping("/login")
    public String login() {
        return "login";
    }

    @GetMapping("/403")
    @ResponseStatus(HttpStatus.FORBIDDEN)
    public String forbidden() {
        return "error/403";
    }

    @GetMapping({"/", "/dashboard"})
    public String dashboard(Model model) {
        return view(model, "dashboard", "dashboard");
    }

    @GetMapping("/firewall/packets")
    public String packets(Model model) {
        return view(model, "firewall/packets", "packets");
    }

    @GetMapping("/firewall/policies/register")
    public String policyRegister(Model model) {
        return view(model, "firewall/policy-register", "policy-register");
    }

    @GetMapping("/firewall/policies/apply")
    public String policyApply(Model model) {
        return view(model, "firewall/policy-apply", "policy-apply");
    }

    @GetMapping("/firewall/policies/validation")
    public String policyValidation(Model model) {
        return view(model, "firewall/policy-validation", "policy-validation");
    }

    @GetMapping("/firewall/policies/report")
    public String policyReport(Model model) {
        return view(model, "firewall/policy-report", "policy-report");
    }

    @GetMapping("/edr/policies/register")
    public String edrPolicyRegister(Model model) {
        return view(model, "edr/policy-register", "edr-policy-register");
    }

    @GetMapping("/edr/policies/apply")
    public String edrPolicyApply(Model model) {
        return view(model, "edr/policy-apply", "edr-policy-apply");
    }

    @GetMapping("/edr/sessions")
    public String edrSessions(Model model) {
        return view(model, "edr/sessions", "edr-sessions");
    }

    @GetMapping("/edr/enrollment")
    public String edrEnrollment(Model model) {
        return view(model, "edr/enrollment", "edr-enrollment");
    }

    @GetMapping("/siem")
    public String siem(Model model) {
        return view(model, "siem/index", "siem");
    }

    @GetMapping("/accounts")
    public String accounts(Model model) {
        return view(model, "accounts/index", "accounts");
    }

    @GetMapping("/accounts/print-logs")
    public String printLogs(Model model) {
        return view(model, "accounts/print-logs", "print-logs");
    }

    private String view(Model model, String template, String activePage) {
        model.addAttribute("activePage", activePage);
        return template;
    }
}
