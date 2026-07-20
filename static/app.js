// frontend logic and interactive elements for website reconx application
// this script handles simulated interactive terminal console logs when scanning,
// client-side tab switching on results, findings accordion toggles, live text-based
// subdomain search filters, light/dark mode triggers, inline svg charts, and handles
// ajax requests to manage baseline setups, save custom comments, and delete records asynchronously.

document.addEventListener("DOMContentLoaded", function () {
    // 1. handle theme manager persistence and switch triggers
    const themeCheckbox = document.getElementById("theme-checkbox");
    if (themeCheckbox) {
        const savedTheme = localStorage.getItem("theme") || "dark";
        if (savedTheme === "light") {
            document.body.classList.add("light-mode");
            themeCheckbox.checked = true;
        } else {
            document.body.classList.remove("light-mode");
            themeCheckbox.checked = false;
        }
        
        themeCheckbox.addEventListener("change", function () {
            if (this.checked) {
                document.body.classList.add("light-mode");
                localStorage.setItem("theme", "light");
            } else {
                document.body.classList.remove("light-mode");
                localStorage.setItem("theme", "dark");
            }
        });
    }

    // 2. handle target scan validation and terminal loading simulation
    const authorizedCheckbox = document.getElementById("authorized");
    const submitButton = document.getElementById("submit-btn");
    const scanForm = document.getElementById("scan-form");
    const loaderOverlay = document.getElementById("loader-overlay");
    const terminalBody = document.getElementById("terminal-body");
    const termTargetDisplay = document.getElementById("term-target-display");
    const targetInput = document.getElementById("target");

    if (authorizedCheckbox && submitButton) {
        authorizedCheckbox.addEventListener("change", function () {
            submitButton.disabled = !this.checked;
        });
    }

    if (scanForm && loaderOverlay && terminalBody && targetInput) {
        scanForm.addEventListener("submit", function (e) {
            // prevent initial submit to run terminal animation
            e.preventDefault();
            
            // set target host in terminal header display
            const targetVal = targetInput.value.trim();
            termTargetDisplay.textContent = targetVal;
            
            // show terminal overlay
            loaderOverlay.classList.remove("hidden");
            
            // list of terminal lines to output with delay
            const logs = [
                { text: "[ <span class='text-info'>INFO</span> ] Validating authorization consent...", delay: 200 },
                { text: "[   <span class='text-success'>OK</span>   ] Authorization validated successfully. Ticket reference recorded.", delay: 700 },
                { text: "[ <span class='text-info'>INFO</span> ] Resolving target DNS mappings...", delay: 1200 },
                { text: "[   <span class='text-success'>OK</span>   ] Host resolved. Mapping records fetched.", delay: 1700 },
                { text: "[ <span class='text-info'>INFO</span> ] Starting Nmap port scans on web services (Ports 1-1024)...", delay: 2200 },
                { text: "[   <span class='text-success'>OK</span>   ] Open web service port analysis complete.", delay: 2700 },
                { text: "[ <span class='text-info'>INFO</span> ] Executing active subdomain enumeration...", delay: 3200 },
                { text: "[   <span class='text-success'>OK</span>   ] Subdomain resolution checks complete.", delay: 3700 },
                { text: "[ <span class='text-info'>INFO</span> ] Auditing web security headers and exposures...", delay: 4200 },
                { text: "[ <span class='text-error'>ALERT</span>] Scanning /.env database configuration exposures...", delay: 4700 },
                { text: "[ <span class='text-info'>INFO</span> ] Compiling results dataset and grading risk score...", delay: 5200 },
                { text: "[   <span class='text-success'>OK</span>   ] Analysis completed. Saving report. Redirecting...", delay: 5700 }
            ];
            
            // step progression timeline node updates mapping
            const stepMapping = [
                { time: 200, step: 0 },
                { time: 1200, step: 1 },
                { time: 2200, step: 2 },
                { time: 3200, step: 3 },
                { time: 4200, step: 4 },
                { time: 5200, step: 5 }
            ];
            
            stepMapping.forEach(mapping => {
                setTimeout(function () {
                    const nodes = document.querySelectorAll(".step-node");
                    nodes.forEach((node, idx) => {
                        if (idx < mapping.step) {
                            node.classList.remove("active");
                            node.classList.add("completed");
                        } else if (idx === mapping.step) {
                            node.classList.add("active");
                        }
                    });
                }, mapping.time);
            });
            
            // execute terminal outputs sequentially
            logs.forEach(log => {
                setTimeout(function () {
                    const line = document.createElement("div");
                    line.className = "term-line";
                    line.innerHTML = log.text;
                    terminalBody.appendChild(line);
                    // scroll to bottom of console
                    terminalBody.scrollTop = terminalBody.scrollHeight;
                }, log.delay);
            });
            
            // submit form programmatically after animations complete
            setTimeout(function () {
                scanForm.submit();
            }, 6000);
        });
    }

    // 3. handle results risk score gauge animation
    const gaugeCircle = document.querySelector(".gauge-circle");
    if (gaugeCircle) {
        const score = parseInt(gaugeCircle.getAttribute("data-score") || "0", 10);
        // max score benchmark threshold
        const maxScore = 24;
        const percentage = Math.min((score / maxScore) * 100, 100);
        const degrees = (percentage / 100) * 360;
        
        let color = "var(--risk-low)";
        if (score >= 12) {
            color = "var(--risk-high)";
        } else if (score >= 5) {
            color = "var(--risk-medium)";
        }
        
        // update css properties
        gaugeCircle.style.setProperty("--gauge-deg", `${degrees}deg`);
        gaugeCircle.style.setProperty("--gauge-color", color);
    }

    // 4. handle client-side tab navigation on results view
    const tabButtons = document.querySelectorAll(".tab-btn");
    const tabPanes = document.querySelectorAll(".tab-pane");

    tabButtons.forEach(button => {
        button.addEventListener("click", function () {
            const targetTab = this.getAttribute("data-tab");

            // clear all active tabs
            tabButtons.forEach(btn => btn.classList.remove("active"));
            tabPanes.forEach(pane => pane.classList.remove("active"));

            // set target active
            this.classList.add("active");
            const activePane = document.getElementById(targetTab);
            if (activePane) {
                activePane.classList.add("active");
            }
        });
    });

    // 5. handle findings accordion toggles
    const accordionTriggers = document.querySelectorAll(".accordion-trigger");
    accordionTriggers.forEach(trigger => {
        trigger.addEventListener("click", function () {
            const wrapper = this.parentElement;
            const details = wrapper.querySelector(".finding-details");
            
            if (details) {
                const isActive = wrapper.classList.contains("active");
                
                // toggle current
                if (isActive) {
                    wrapper.classList.remove("active");
                    details.classList.add("hidden");
                } else {
                    wrapper.classList.add("active");
                    details.classList.remove("hidden");
                }
            }
        });
    });

    // 6. handle live subdomain searches
    const subdomainSearch = document.getElementById("subdomain-search");
    const subdomainRows = document.querySelectorAll(".subdomain-row");
    const subCountSpan = document.getElementById("sub-count");

    if (subdomainSearch && subdomainRows) {
        subdomainSearch.addEventListener("input", function () {
            const query = this.value.toLowerCase().trim();
            let visibleCount = 0;
            
            subdomainRows.forEach(row => {
                const nameCell = row.querySelector(".subdomain-name");
                if (nameCell) {
                    const text = nameCell.textContent.toLowerCase();
                    if (text.includes(query)) {
                        row.classList.remove("hidden");
                        visibleCount++;
                    } else {
                        row.classList.add("hidden");
                    }
                }
            });
            
            if (subCountSpan) {
                subCountSpan.textContent = visibleCount;
            }
        });
    }

    // 7. handle baseline setting AJAX requests
    const setBaselineBtn = document.getElementById("set-baseline-btn");

    if (setBaselineBtn) {
        setBaselineBtn.addEventListener("click", function () {
            if (this.classList.contains("disabled")) {
                return;
            }

            const scanId = this.getAttribute("data-scan-id");
            if (!scanId) return;

            this.textContent = "Saving baseline...";
            this.classList.add("disabled");

            fetch(`/set_baseline/${scanId}`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                }
            })
            .then(response => {
                if (!response.ok) {
                    throw new Error("failed to set scan as baseline");
                }
                return response.json();
            })
            .then(data => {
                if (data.status === "success") {
                    this.textContent = "Current Baseline";
                    window.location.reload();
                } else {
                    alert(data.message || "Failed to save baseline.");
                    this.textContent = "Set as Baseline";
                    this.classList.remove("disabled");
                }
            })
            .catch(err => {
                console.error(err);
                alert("An error occurred while communicating with the server.");
                this.textContent = "Set as Baseline";
                this.classList.remove("disabled");
            });
        });
    }

    // 8. handle inline notes editing in history view
    const editNotesBtns = document.querySelectorAll(".btn-edit-notes");
    const saveNotesBtns = document.querySelectorAll(".btn-save-notes");
    const cancelNotesBtns = document.querySelectorAll(".btn-cancel-notes");

    editNotesBtns.forEach(btn => {
        btn.addEventListener("click", function () {
            const scanId = this.getAttribute("data-scan-id");
            const textSpan = document.getElementById(`notes-text-${scanId}`);
            const editorBox = document.getElementById(`editor-${scanId}`);
            
            if (textSpan && editorBox) {
                textSpan.classList.add("hidden");
                editorBox.classList.remove("hidden");
                this.classList.add("hidden");
            }
        });
    });

    cancelNotesBtns.forEach(btn => {
        btn.addEventListener("click", function () {
            const scanId = this.getAttribute("data-scan-id");
            const textSpan = document.getElementById(`notes-text-${scanId}`);
            const editorBox = document.getElementById(`editor-${scanId}`);
            const editBtn = document.querySelector(`.btn-edit-notes[data-scan-id="${scanId}"]`);
            
            if (textSpan && editorBox && editBtn) {
                textSpan.classList.remove("hidden");
                editorBox.classList.add("hidden");
                editBtn.classList.remove("hidden");
            }
        });
    });

    saveNotesBtns.forEach(btn => {
        btn.addEventListener("click", function () {
            const scanId = this.getAttribute("data-scan-id");
            const inputField = document.getElementById(`input-${scanId}`);
            const textSpan = document.getElementById(`notes-text-${scanId}`);
            const editorBox = document.getElementById(`editor-${scanId}`);
            const editBtn = document.querySelector(`.btn-edit-notes[data-scan-id="${scanId}"]`);
            
            if (!inputField || !textSpan || !editorBox || !editBtn) return;
            
            const notesVal = inputField.value.trim();
            
            // send ajax post request to save notes
            fetch(`/save_notes/${scanId}`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ notes: notesVal })
            })
            .then(res => {
                if (!res.ok) throw new Error("failed to save notes");
                return res.json();
            })
            .then(data => {
                if (data.status === "success") {
                    textSpan.textContent = notesVal || "No notes added";
                    textSpan.classList.remove("hidden");
                    editorBox.classList.add("hidden");
                    editBtn.classList.remove("hidden");
                } else {
                    alert(data.message || "Failed to save notes.");
                }
            })
            .catch(err => {
                console.error(err);
                alert("An error occurred while saving notes.");
            });
        });
    });

    // 9. handle scan deletion AJAX requests in history
    const deleteScanBtns = document.querySelectorAll(".btn-delete-scan");
    deleteScanBtns.forEach(btn => {
        btn.addEventListener("click", function () {
            const scanId = this.getAttribute("data-scan-id");
            if (!scanId) return;
            
            if (confirm("Are you sure you want to permanently delete this scan record?")) {
                fetch(`/delete_scan/${scanId}`, {
                    method: "POST"
                })
                .then(res => {
                    if (!res.ok) throw new Error("failed to delete scan");
                    return res.json();
                })
                .then(data => {
                    if (data.status === "success") {
                        const row = document.getElementById(`row-${scanId}`);
                        if (row) {
                            // trigger fade out animation
                            row.classList.add("deleting");
                            setTimeout(function () {
                                row.remove();
                            }, 400);
                        }
                    } else {
                        alert(data.message || "Failed to delete scan record.");
                    }
                })
                .catch(err => {
                    console.error(err);
                    alert("An error occurred while deleting the scan.");
                });
            }
        });
    });

    // 10. draw history tracking timeline svg chart
    const historyChartContainer = document.getElementById("history-line-chart");
    if (historyChartContainer) {
        const rows = Array.from(document.querySelectorAll(".history-row"));
        if (rows.length > 0) {
            // take up to the last 10 scans
            const recentScans = rows.slice(0, 10).reverse();
            const width = 600;
            const height = 150;
            const padding = 20;
            
            const points = recentScans.map(row => {
                const ts = row.cells[1].textContent.trim();
                const riskBadge = row.querySelector(".badge");
                
                // convert risk levels into points
                let score = 2;
                if (riskBadge.classList.contains("high-risk-badge") || riskBadge.textContent.toLowerCase().includes("high")) {
                    score = 15;
                } else if (riskBadge.classList.contains("medium-risk-badge") || riskBadge.textContent.toLowerCase().includes("medium")) {
                    score = 7;
                }
                
                return {
                    label: ts.split(" ")[0].slice(5), // mm-dd format
                    score: score
                };
            });
            
            // calculate scale coordinates
            const stepX = (width - padding * 2) / (points.length - 1 || 1);
            const stepY = (height - padding * 2) / 16;
            
            let pathD = "";
            let dots = "";
            let labels = "";
            
            points.forEach((pt, idx) => {
                const x = padding + idx * stepX;
                const y = height - padding - pt.score * stepY;
                
                if (idx === 0) {
                    pathD += `M ${x} ${y}`;
                } else {
                    pathD += ` L ${x} ${y}`;
                }
                
                // node bullet circles
                dots += `<circle cx="${x}" cy="${y}" r="4" fill="var(--accent)" stroke="var(--bg-card)" stroke-width="2"/>`;
                // text overlay labels
                labels += `<text x="${x}" y="${y - 8}" fill="var(--text-muted)" font-size="9" font-weight="bold" text-anchor="middle">${pt.score}</text>`;
                labels += `<text x="${x}" y="${height - 4}" fill="var(--text-muted)" font-size="8" text-anchor="middle">${pt.label}</text>`;
            });
            
            const svgContent = `
                <svg viewBox="0 0 ${width} ${height}" width="100%" height="100%">
                    <!-- background grid indicators -->
                    <line x1="${padding}" y1="${padding}" x2="${width - padding}" y2="${padding}" stroke="var(--border-color)" stroke-dasharray="2,2"/>
                    <line x1="${padding}" y1="${height / 2}" x2="${width - padding}" y2="${height / 2}" stroke="var(--border-color)" stroke-dasharray="2,2"/>
                    <line x1="${padding}" y1="${height - padding}" x2="${width - padding}" y2="${height - padding}" stroke="var(--border-color)"/>
                    
                    <!-- connection paths -->
                    <path d="${pathD}" fill="none" stroke="var(--accent)" stroke-width="3" stroke-linecap="round"/>
                    
                    <!-- bullets and overlay -->
                    ${dots}
                    ${labels}
                </svg>
            `;
            
            historyChartContainer.innerHTML = svgContent;
        } else {
            const chartWrapper = document.querySelector(".timeline-chart-wrapper");
            if (chartWrapper) {
                chartWrapper.classList.add("hidden");
            }
        }
    }
});
