(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

  const revealTimers = new Map();

  function maskPasswordCell(cell, credentialId) {
    cell.textContent = "••••••••••••";
    cell.dataset.revealed = "false";
    const row = cell.closest("tr");
    if (row) {
      const toggleBtn = row.querySelector(".js-reveal-btn");
      if (toggleBtn) toggleBtn.textContent = "Reveal";
    }
    const existingTimer = revealTimers.get(credentialId);
    if (existingTimer) {
      clearTimeout(existingTimer);
      revealTimers.delete(credentialId);
    }
  }

  function clearAllDecryptedDom() {
    document.querySelectorAll(".js-pw-cell").forEach((cell) => {
      maskPasswordCell(cell, cell.dataset.id);
    });
    document.querySelectorAll('input[name="password"]').forEach((input) => {
      input.value = "";
    });
  }

  // Reveal / Manual Hide with 30-second auto-hide timer
  document.querySelectorAll(".js-reveal-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.id;
      const row = btn.closest("tr");
      const cell = row ? row.querySelector(".js-pw-cell") : null;
      if (!cell) return;

      if (cell.dataset.revealed === "true") {
        maskPasswordCell(cell, id);
        return;
      }

      try {
        const resp = await fetch(`/vault/credentials/${id}/reveal`, {
          method: "GET",
          headers: { Accept: "application/json" },
        });
        if (!resp.ok) {
          if (resp.status === 401) {
            clearAllDecryptedDom();
            window.location.href = "/login";
          }
          return;
        }
        const data = await resp.json();
        cell.textContent = data.password;
        cell.dataset.revealed = "true";
        btn.textContent = "Hide";

        const existingTimer = revealTimers.get(id);
        if (existingTimer) clearTimeout(existingTimer);

        const timerId = setTimeout(() => {
          maskPasswordCell(cell, id);
        }, 30000);
        revealTimers.set(id, timerId);
      } catch (_err) {
        // Ignore network errors safely
      }
    });
  });

  // Edit modal wiring
  const editModal = document.getElementById("edit-modal");
  const editForm = document.getElementById("edit-credential-form");
  const editName = document.getElementById("edit-name");
  const editUsername = document.getElementById("edit-username");
  const editPassword = document.getElementById("edit-password");
  const closeEditBtn = document.getElementById("close-edit-modal");

  document.querySelectorAll(".js-edit-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!editModal || !editForm) return;
      editForm.action = `/vault/credentials/${btn.dataset.id}/edit`;
      editName.value = btn.dataset.name || "";
      editUsername.value = btn.dataset.username || "";
      editPassword.value = "";
      editModal.classList.remove("hidden");
    });
  });

  if (closeEditBtn && editModal) {
    closeEditBtn.addEventListener("click", () => {
      editPassword.value = "";
      editModal.classList.add("hidden");
    });
  }

  // Password Generator Modal
  const genModal = document.getElementById("generator-modal");
  const openGenButtons = document.querySelectorAll(".js-open-generator");
  const closeGenBtn = document.getElementById("close-generator-modal");
  const runGenBtn = document.getElementById("run-generator-btn");
  const applyGenBtn = document.getElementById("apply-generated-btn");
  const genOutput = document.getElementById("gen-output");
  let activePasswordInput = null;

  openGenButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.dataset.target;
      activePasswordInput = document.getElementById(targetId);
      if (genModal) {
        genModal.classList.remove("hidden");
      }
    });
  });

  if (closeGenBtn && genModal) {
    closeGenBtn.addEventListener("click", () => {
      genModal.classList.add("hidden");
    });
  }

  if (runGenBtn && genOutput) {
    runGenBtn.addEventListener("click", async () => {
      const length = document.getElementById("gen-length").value;
      const useUpper = document.getElementById("gen-upper").checked;
      const useLower = document.getElementById("gen-lower").checked;
      const useDigits = document.getElementById("gen-digits").checked;
      const useSpecial = document.getElementById("gen-special").checked;

      const resp = await fetch("/vault/generate-password", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": csrfToken,
          Accept: "application/json",
        },
        body: JSON.stringify({
          length: Number(length),
          use_upper: useUpper,
          use_lower: useLower,
          use_digits: useDigits,
          use_special: useSpecial,
        }),
      });
      const data = await resp.json();
      if (resp.ok && data.password) {
        genOutput.value = data.password;
      } else {
        genOutput.value = data.error || "Error generating password";
      }
    });
  }

  if (applyGenBtn && genModal && genOutput) {
    applyGenBtn.addEventListener("click", () => {
      if (activePasswordInput && genOutput.value) {
        activePasswordInput.value = genOutput.value;
      }
      genModal.classList.add("hidden");
    });
  }

  // Client-side inactivity countdown
  const countdownEl = document.getElementById("inactivity-countdown");
  const lockForm = document.getElementById("auto-lock-form");
  if (countdownEl && countdownEl.dataset.minutes) {
    let remainingSeconds = Math.max(60, Number(countdownEl.dataset.minutes) * 60);

    function renderCountdown() {
      const mins = Math.floor(remainingSeconds / 60);
      const secs = remainingSeconds % 60;
      countdownEl.textContent = `Lock in ${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
    }

    renderCountdown();
    setInterval(() => {
      remainingSeconds -= 1;
      if (remainingSeconds <= 0) {
        clearAllDecryptedDom();
        if (lockForm) {
          lockForm.submit();
        } else {
          window.location.href = "/login";
        }
        return;
      }
      renderCountdown();
    }, 1000);
  }
})();
