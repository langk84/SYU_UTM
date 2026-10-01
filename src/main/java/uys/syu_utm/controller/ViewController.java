package uys.syu_utm.controller;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
@Controller
public class ViewController {
    @GetMapping("/") public String root() { return "redirect:/dashboard"; }
    @GetMapping("/403") public String forbidden() { return "error/403"; }
    @GetMapping("/dashboard")
    public String page0(Model model) { model.addAttribute("activePage", "dashboard"); return "dashboard"; }
}
