(function () {
  function setTheme(theme) {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("p3394.theme", theme);
    document.querySelectorAll("[data-theme-toggle]").forEach(function (button) {
      var isDark = theme === "dark";
      var label = button.querySelector("[data-theme-label]");
      button.setAttribute("aria-pressed", isDark ? "true" : "false");
      if (label) {
        label.textContent = isDark ? "Dark" : "Light";
      }
    });
  }

  var currentTheme = document.documentElement.dataset.theme || "light";
  setTheme(currentTheme);

  document.querySelectorAll("[data-theme-toggle]").forEach(function (button) {
    button.addEventListener("click", function () {
      setTheme((document.documentElement.dataset.theme || "light") === "dark" ? "light" : "dark");
    });
  });

  var slug = document.body.dataset.slug;
  if (slug) {
    var completed = JSON.parse(localStorage.getItem("p3394.completedPages") || "[]");
    if (!completed.includes(slug)) {
      completed.push(slug);
      localStorage.setItem("p3394.completedPages", JSON.stringify(completed));
    }
  }

  document.querySelectorAll("[data-os-tab]").forEach(function (root) {
    var selected = localStorage.getItem("p3394.os") || root.dataset.defaultOs || "macos";
    var panels = root.querySelectorAll("[role='tabpanel']");
    var buttons = root.querySelectorAll("[role='tab']");
    function activate(os) {
      localStorage.setItem("p3394.os", os);
      buttons.forEach(function (button) {
        button.setAttribute("aria-selected", button.dataset.os === os ? "true" : "false");
      });
      panels.forEach(function (panel) {
        panel.classList.toggle("hidden", panel.dataset.os !== os);
      });
    }
    buttons.forEach(function (button) {
      button.addEventListener("click", function () {
        activate(button.dataset.os);
      });
    });
    activate(selected);
  });

  document.querySelectorAll("pre > code").forEach(function (code, index) {
    var pre = code.parentElement;
    if (!pre || pre.parentElement.classList.contains("code-block")) {
      return;
    }

    var language = "text";
    code.className.split(/\s+/).some(function (className) {
      if (className.indexOf("language-") === 0) {
        language = className.replace("language-", "") || "text";
        return true;
      }
      return false;
    });

    var wrapper = document.createElement("div");
    wrapper.className = "code-block";
    wrapper.dataset.language = language;
    pre.parentNode.insertBefore(wrapper, pre);
    wrapper.appendChild(pre);

    var toolbar = document.createElement("div");
    toolbar.className = "code-block-toolbar";

    var label = document.createElement("span");
    label.className = "code-language";
    label.textContent = language;

    var button = document.createElement("button");
    button.type = "button";
    button.className = "copy-code";
    button.textContent = "Copy";
    button.setAttribute("aria-label", "Copy code block " + (index + 1));

    toolbar.appendChild(label);
    toolbar.appendChild(button);
    wrapper.insertBefore(toolbar, pre);

    button.addEventListener("click", async function () {
      var text = code.textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        button.textContent = "Copied";
        window.setTimeout(function () {
          button.textContent = "Copy";
        }, 1400);
      } catch (error) {
        var range = document.createRange();
        range.selectNodeContents(code);
        var selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        button.textContent = "Selected";
      }
    });
  });

  document.querySelectorAll("[data-editable-command]").forEach(function (form, index) {
    var textarea = form.querySelector("textarea");
    var button = form.querySelector("[data-copy-editable]");
    if (!textarea || !button) {
      return;
    }

    function resize() {
      textarea.style.height = "auto";
      textarea.style.height = textarea.scrollHeight + 2 + "px";
    }

    textarea.addEventListener("input", resize);
    resize();

    button.addEventListener("click", async function () {
      try {
        await navigator.clipboard.writeText(textarea.value);
        button.textContent = "Copied";
        window.setTimeout(function () {
          button.textContent = "Copy";
        }, 1400);
      } catch (error) {
        textarea.focus();
        textarea.select();
        button.textContent = "Selected";
      }
    });

    button.setAttribute("aria-label", "Copy editable command block " + (index + 1));
  });

  var ack = document.querySelector("[data-ack-control]");
  var next = document.querySelector("[data-ack-next]");
  if (ack && next) {
    var key = "p3394.ack." + (document.body.dataset.slug || "page");
    function sync() {
      var accepted = localStorage.getItem(key) === "true" || ack.checked;
      ack.checked = accepted;
      next.setAttribute("aria-disabled", accepted ? "false" : "true");
    }
    ack.addEventListener("change", function () {
      localStorage.setItem(key, ack.checked ? "true" : "false");
      sync();
    });
    sync();
  }

  document.querySelectorAll("[data-exit-guide]").forEach(function (button) {
    button.addEventListener("click", function () {
      window.close();
      window.setTimeout(function () {
        if (!window.closed) {
          window.location.href = "about:blank";
        }
      }, 80);
    });
  });
}());
