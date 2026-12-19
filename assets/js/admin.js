jQuery(document).ready(function($) {

    // --- Toast Notifications ---
    function showToast(message, type = 'success') {
        let toast = $('#metzler-webshield-toast');
        if (toast.length === 0) {
            toast = $('<div id="metzler-webshield-toast"></div>').appendTo('body');
        }
        toast.removeClass('toast-error').text(message);
        if (type === 'error') {
            toast.addClass('toast-error');
        }
        toast.stop(true, true).fadeIn(300).delay(4000).fadeOut(300);
    }

    // --- Clean Confirmation Modal ---
    function escapeHtml(text) {
        return $('<div>').text(text == null ? '' : String(text)).html();
    }

    // options.note: show an optional text field, its value is passed to onConfirm
    function showConfirm(message, onConfirm, title, options) {
        options = options || {};
        title = title || (window.metzler_webshield_ajax && metzler_webshield_ajax.i18n && metzler_webshield_ajax.i18n.confirm_title ? metzler_webshield_ajax.i18n.confirm_title : 'Bestätigung erforderlich');
        let modal = $('#metzler-webshield-confirm-modal');
        if (modal.length === 0) {
            modal = $(`
                <div id="metzler-webshield-confirm-modal" style="display:none; position:fixed; inset:0; z-index:9999999; background:rgba(0,0,0,0.5); align-items:center; justify-content:center;">
                    <div style="background:#fff; border-radius:6px; max-width:420px; width:90%; padding:22px 24px; box-shadow:0 8px 24px rgba(0,0,0,0.2); border:1px solid #c3c4c7; box-sizing:border-box;">
                        <h3 class="metzler-modal-title" style="margin:0 0 10px 0; font-size:15px; font-weight:600; color:#1d2327;"></h3>
                        <p class="metzler-modal-body" style="margin:0 0 20px 0; font-size:13px; color:#50575e; line-height:1.5;"></p>
                        <label class="metzler-modal-note-wrap" style="display:none; margin:0 0 20px 0; font-size:13px; color:#1d2327;">
                            <span class="metzler-modal-note-label" style="display:block; margin-bottom:6px;"></span>
                            <textarea class="metzler-modal-note" rows="3" maxlength="500" style="width:100%; box-sizing:border-box;"></textarea>
                        </label>
                        <div style="display:flex; justify-content:flex-end; gap:8px;">
                            <button type="button" class="button metzler-modal-cancel" style="min-height:30px;">Abbrechen</button>
                            <button type="button" class="button button-primary metzler-modal-confirm" style="min-height:30px;">Bestätigen</button>
                        </div>
                    </div>
                </div>
            `).appendTo('body');
        }
        modal.find('.metzler-modal-title').text(title);
        modal.find('.metzler-modal-body').text(message);
        modal.find('.metzler-modal-note').val('');
        modal.find('.metzler-modal-note-label').text(options.noteLabel || '');
        modal.find('.metzler-modal-note-wrap').toggle(!!options.note);
        modal.css('display', 'flex');

        modal.off('click', '.metzler-modal-confirm').on('click', '.metzler-modal-confirm', function() {
            const note = modal.find('.metzler-modal-note').val();
            modal.hide();
            if (typeof onConfirm === 'function') onConfirm(note);
        });
        modal.off('click', '.metzler-modal-cancel').on('click', '.metzler-modal-cancel', function() {
            modal.hide();
        });
    }

    let scanInProgress = false;
    
    let issuesFound = 0;
    
    let currentModule = '';
    let scanStartTime = 0;

    

    function setHeroStatus(status, title, subtitle) {
        const hero = $('#metzler-webshield-hero');
        const icon = hero.find('.hero-icon .dashicons');
        
        hero.removeClass('status-safe status-warning status-scanning status-loading');
        hero.addClass('status-' + status);
        
        icon.removeClass('dashicons-shield dashicons-shield-alt dashicons-warning');
        
        if (status === 'safe') {
            hero.removeClass('status-warning status-scanning status-loading').addClass('status-safe');
            icon.addClass('dashicons-shield');
        } else if (status === 'warning') {
            hero.removeClass('status-safe status-scanning status-loading').addClass('status-warning');
            icon.addClass('dashicons-warning');
        } else if (status === 'scanning') {
            hero.removeClass('status-safe status-warning status-loading').addClass('status-scanning');
            icon.addClass('dashicons-shield-alt');
        }
        
        if (title) $('#hero-title').text(title);
        if (subtitle) $('#hero-subtitle').text(subtitle);
    }

    

    // Technical log table (folded away in the audit log tab), then the findings box
    function fetchLogs(callback) {
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_get_logs'
        }, function(response) {
            if (response.success && response.data.logs) {
                renderLogs(response.data.logs);
            }
            fetchFindings(callback);
        }).fail(function() {
            fetchFindings(callback);
        });
    }

    // Findings box: what the scanners found and nothing else. During a scan only what this scan found so far.
    function fetchFindings(callback) {
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_get_findings',
            scan_only: scanInProgress ? 1 : 0
        }, function(response) {
            if (response.success) {
                issuesFound = response.data.count;
                $('#metzler-webshield-findings-body').html(response.data.html);
                $('#metzler-webshield-findings-count').text(issuesFound).toggle(issuesFound > 0);

                if (scanInProgress) {
                    if (issuesFound > 0) {
                        setHeroStatus('warning', metzler_webshield_ajax.i18n.hero_risks, metzler_webshield_ajax.i18n.hero_risks_scan);
                    }
                } else if (issuesFound > 0) {
                    setHeroStatus('warning', metzler_webshield_ajax.i18n.hero_risks, metzler_webshield_ajax.i18n.hero_check_log);
                } else {
                    setHeroStatus('safe', metzler_webshield_ajax.i18n.hero_secure, metzler_webshield_ajax.i18n.hero_guards_active);
                }
            }
            if (callback) callback();
        }).fail(function() {
            if (callback) callback();
        });
    }

    function renderLogs(logs) {
        const tbody = $('#metzler-webshield-log-body');
        tbody.empty();
        
        if (!logs || logs.length === 0) {
            tbody.append('<tr><td colspan="3" style="text-align:center;">' + metzler_webshield_ajax.i18n.log_empty + '</td></tr>');
            return;
        }

        logs.forEach(log => {
            let timeStr = log.time || '';
            try {
                if (log.time) {
                    const dateObj = new Date(log.time.replace(' ', 'T'));
                    if (!isNaN(dateObj.getTime())) {
                        timeStr = dateObj.toLocaleDateString([], { month: 'short', day: 'numeric' }) + ' ' + dateObj.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
                    }
                }
            } catch (e) {
                timeStr = log.time;
            }

            const trClass = 'metzler-webshield-row-' + (log.severity || 'info');
            const tr = `<tr class="${trClass}">
                <td>${timeStr}</td>
                <td><span class="metzler-webshield-log-module">${log.type || 'system'}</span></td>
                <td class="metzler-webshield-log-severity-${log.severity || 'info'}">${log.message}</td>
            </tr>`;
            tbody.append(tr);
        });
    }

    $(document).on('click', '.metzler-webshield-update-btn', function(e) {
        e.preventDefault();
        const btn = $(this);
        const updateType = btn.data('update-type');
        const updateItem = btn.data('update-item');
        
        btn.prop('disabled', true).text(metzler_webshield_ajax.i18n.updating);
        
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_do_update',
            update_type: updateType,
            update_item: updateItem
        }, function(response) {
            if (response.success) {
                btn.replaceWith('<span style="color:#00a32a;">' + metzler_webshield_ajax.i18n.update_success + '</span>');
                issuesFound = Math.max(0, issuesFound - 1);
                if (issuesFound === 0) {
                    setHeroStatus('safe', metzler_webshield_ajax.i18n.hero_secure, metzler_webshield_ajax.i18n.hero_issues_fixed);
                }
            } else {
                btn.text(metzler_webshield_ajax.i18n.update_error);
                showToast(response.data.message || metzler_webshield_ajax.i18n.generic_error, 'error');
            }
        });
    });

    function processQueue() {
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_process_queue'
        }, function(response) {
            if (response.success) {
                if (response.data.report) {
                    $('#metzler-webshield-scan-report').html(response.data.report);
                }
                if (response.data.status === 'processing') {
                    $('#scan-status-text').text(response.data.message);
                    currentModule = response.data.task;
                    updateScanStage(currentModule);

                    fetchFindings();
                    processQueue();
                } else if (response.data.status === 'complete') {
                    finishScan();
                }
            } else {
                $('#scan-status-text').text(metzler_webshield_ajax.i18n.scan_aborted_msg + response.data.message);
                finishScan();
            }
        }).fail(function() {
            $('#scan-status-text').text(metzler_webshield_ajax.i18n.connection_error);
            setTimeout(processQueue, 2000);
        });
    }

    // One line with the current step and a bar that moves by steps: each step owns an equal share of the
    // bar and creeps towards its end while it runs (a step carries several seconds of work per request)
    const scanStep = $('#scan-step');
    const stageOrder = scanStep.length ? (scanStep.data('order') || []) : [];
    const stageLabels = scanStep.length ? (scanStep.data('labels') || {}) : {};
    let stageState = { task: '', inner: 0, percent: 0 };

    function setProgress(percent) {
        stageState.percent = Math.max(stageState.percent, Math.min(100, percent));
        $('#scan-progress-fill').css('width', stageState.percent + '%');
    }

    function updateScanStage(currentTask) {
        if (currentTask === 'complete') {
            setProgress(100);
            $('#scan-step-counter').text('');
            return;
        }
        if (currentTask === 'init') {
            stageState = { task: 'init', inner: 0, percent: 0 };
            setProgress(3);
            $('#scan-stage-label').text(stageLabels.init || '');
            $('#scan-step-counter').text('');
            return;
        }

        if (stageState.task !== currentTask) {
            stageState.task = currentTask;
            stageState.inner = 0;
        }
        stageState.inner += (1 - stageState.inner) * 0.15;

        const index = stageOrder.indexOf(currentTask);
        if (index === -1) {
            // Task of an add-on that is not in the list
            setProgress(stageState.percent + (95 - stageState.percent) * 0.1);
            $('#scan-stage-label').text(currentTask);
            return;
        }
        setProgress(3 + 94 * (index + stageState.inner * 0.95) / stageOrder.length);
        $('#scan-stage-label').text(stageLabels[currentTask] || currentTask);
        $('#scan-step-counter').text(metzler_webshield_ajax.i18n.scan_step.replace('%1$d', index + 1).replace('%2$d', stageOrder.length));
    }

    $('#btn-start-scan').on('click', function() {
        if(scanInProgress) return;
        scanInProgress = true;
        
        $('#metzler-webshield-scan-controls').hide();
        $('#scan-progress-wrapper').show();
        $('#btn-cancel-scan').show();
        $('#scan-status-text').text(metzler_webshield_ajax.i18n.init_scan);

        updateScanStage('init');

        setHeroStatus('scanning', metzler_webshield_ajax.i18n.hero_scan_running, metzler_webshield_ajax.i18n.hero_scan_desc);
        // The findings of this scan replace the list as they come in
        $('#metzler-webshield-scan-report').empty();
        $('#metzler-webshield-findings-body').empty();
        $('#metzler-webshield-findings-count').hide();
        
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_start_scan'
        }, function(response) {
            if(response.success) {
                scanStartTime = Date.now();
                processQueue();
                
            } else {
                scanInProgress = false;
                $('#scan-progress-wrapper').hide();
                $('#btn-cancel-scan').hide();
                $('#metzler-webshield-scan-controls').show();
                fetchLogs();
                showToast(response.data ? response.data.message : 'Error starting scan', 'error');
            }
        });
    });

    $('#btn-cancel-scan').on('click', function(e) {
        e.preventDefault();
        showConfirm(metzler_webshield_ajax.i18n.confirm_cancel_scan, function() {
            scanInProgress = false;
            $('#btn-cancel-scan').hide();
            $('#scan-progress-wrapper').hide();
            $('#metzler-webshield-scan-controls').show();
            
            $.post(metzler_webshield_ajax.ajax_url, {
                _wpnonce: metzler_webshield_ajax.nonce,
                action: 'metzler_webshield_cancel_scan'
            }, function(response) {
                setHeroStatus('warning', metzler_webshield_ajax.i18n.hero_scan_aborted, metzler_webshield_ajax.i18n.hero_aborted_desc);
                $('#metzler-webshield-scan-report').empty();
                fetchLogs();
            });
        });
    });

    function finishScan() {
        scanInProgress = false;
        
        
        $('#btn-cancel-scan').hide();

        updateScanStage('complete');
        
        const now = new Date().toLocaleString();
        $('#stat-last-scan').text(now);
        
        fetchLogs(function() {
            setTimeout(() => {
                $('#scan-progress-wrapper').slideUp();
                $('#metzler-webshield-scan-controls').slideDown();
                
                if (issuesFound > 0) {
                    setHeroStatus('warning', metzler_webshield_ajax.i18n.hero_risks, metzler_webshield_ajax.i18n.hero_issues_found);
                } else {
                    setHeroStatus('safe', metzler_webshield_ajax.i18n.hero_secure, metzler_webshield_ajax.i18n.hero_no_threats);
                }
            }, 1000);
        });
    }

    $('#btn-refresh-logs').on('click', function() { fetchLogs(); });

    // --- Audit log: filter by category, page backwards ---
    let auditCategory = '';

    function loadAudit(before) {
        const tbody = $('#metzler-webshield-audit-body');
        const more = $('#btn-audit-more');
        more.prop('disabled', true);
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_get_audit',
            category: auditCategory,
            before: before || 0
        }, function(response) {
            more.prop('disabled', false);
            if (!response.success) return;
            if (!before) tbody.empty();
            tbody.append(response.data.html);
            if (tbody.children().length === 0) {
                tbody.append($('<tr class="metzler-webshield-audit-empty"><td colspan="5" style="text-align:center;"></td></tr>').find('td').text(tbody.data('empty')).end());
            }
            more.data('before', response.data.last_id).toggle(!!response.data.more);
        }).fail(function() {
            more.prop('disabled', false);
        });
    }

    $('.metzler-webshield-audit-filter').on('click', 'button', function() {
        $(this).addClass('is-active').siblings().removeClass('is-active');
        auditCategory = String($(this).data('category') || '');
        loadAudit(0);
    });

    $('#btn-audit-more').on('click', function() {
        loadAudit($(this).data('before'));
    });
    
    $('#btn-clear-logs').on('click', function() {
        showConfirm(metzler_webshield_ajax.i18n.confirm_clear_log, function() {
            $.post(metzler_webshield_ajax.ajax_url, {
                _wpnonce: metzler_webshield_ajax.nonce,
                action: 'metzler_webshield_clear_logs'
            }, function(response) {
                if(response.success) {
                    fetchLogs();
                }
            });
        });
    });
    
    $('#btn-create-baseline').on('click', function() {
        const btn = $(this);
        btn.prop('disabled', true).text(metzler_webshield_ajax.i18n.creating_baseline);
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_create_baseline'
        }, function(response) {
            if(response.success) {
                showToast(response.data.message);
                fetchLogs();
            }
            btn.prop('disabled', false).text(metzler_webshield_ajax.i18n.set_fim_baseline);
        });
    });

    // --- UX Buttons (Safe & Quarantine) ---
    $(document).on('click', '.metzler-webshield-q-safe', function(e) {
        e.preventDefault();
        const btn = $(this);
        const path = btn.data('path');
        btn.text(metzler_webshield_ajax.i18n.saving);
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_accept_fim',
            path: path
        }, function(response) {
            if(response.success) {
                btn.closest('td').append('<span style="color:green;"> ' + metzler_webshield_ajax.i18n.marked_safe + '</span>');
                btn.siblings('.metzler-webshield-q-move').remove();
                btn.remove();
                fetchLogs();
            }
        });
    });

    // Modified core and plugin files: compare with and restore the verified original from WordPress.org
    function showDiffModal(html) {
        let modal = $('#metzler-webshield-diff-modal');
        if (modal.length === 0) {
            modal = $('<div id="metzler-webshield-diff-modal"><div class="metzler-webshield-diff-dialog">'
                + '<div class="metzler-webshield-diff-head"><h3></h3><button type="button" class="button metzler-webshield-diff-close"></button></div>'
                + '<div class="metzler-webshield-diff-body"></div></div></div>').appendTo('body');
            modal.on('click', function(e) {
                if (e.target === this || $(e.target).hasClass('metzler-webshield-diff-close')) modal.hide();
            });
            $(document).on('keydown', function(e) {
                if (e.key === 'Escape') modal.hide();
            });
        }
        modal.find('h3').text(metzler_webshield_ajax.i18n.diff_title);
        modal.find('.metzler-webshield-diff-close').text(metzler_webshield_ajax.i18n.close);
        modal.find('.metzler-webshield-diff-body').html(html);
        modal.css('display', 'flex');
    }

    $(document).on('click', '.metzler-webshield-q-diff', function(e) {
        e.preventDefault();
        const btn = $(this);
        showDiffModal('<p>' + escapeHtml(metzler_webshield_ajax.i18n.diff_loading) + '</p>');
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_original_diff',
            path: btn.data('path')
        }, function(response) {
            if (response.success) {
                // Built by wp_text_diff() on the server, every line of both files is escaped there
                showDiffModal(response.data.html);
            } else {
                showDiffModal('<p>' + escapeHtml(response.data && response.data.message ? response.data.message : metzler_webshield_ajax.i18n.generic_error) + '</p>');
            }
        }).fail(function() {
            showDiffModal('<p>' + escapeHtml(metzler_webshield_ajax.i18n.connection_error) + '</p>');
        });
    });

    $(document).on('click', '.metzler-webshield-q-original', function(e) {
        e.preventDefault();
        const btn = $(this);
        showConfirm(metzler_webshield_ajax.i18n.restore_confirm, function() {
            btn.prop('disabled', true).text(metzler_webshield_ajax.i18n.restoring);
            $.post(metzler_webshield_ajax.ajax_url, {
                _wpnonce: metzler_webshield_ajax.nonce,
                action: 'metzler_webshield_restore_original',
                path: btn.data('path')
            }, function(response) {
                if (response.success) {
                    showToast(metzler_webshield_ajax.i18n.restored);
                    fetchLogs();
                } else {
                    btn.prop('disabled', false).text(metzler_webshield_ajax.i18n.restore_title.replace('?', ''));
                    showToast(response.data && response.data.message ? response.data.message : metzler_webshield_ajax.i18n.generic_error, 'error');
                }
            }).fail(function() {
                btn.prop('disabled', false);
                showToast(metzler_webshield_ajax.i18n.connection_error, 'error');
            });
        }, metzler_webshield_ajax.i18n.restore_title);
    });

    $(document).on('click', '.metzler-webshield-delete-user', function(e) {
        e.preventDefault();
        const btn = $(this);
        const userId = btn.data('user-id');
        showConfirm(metzler_webshield_ajax.i18n.delete_confirm, function() {
            btn.prop('disabled', true).text(metzler_webshield_ajax.i18n.deleting);
            $.post(metzler_webshield_ajax.ajax_url, {
                _wpnonce: metzler_webshield_ajax.nonce,
                action: 'metzler_webshield_delete_user',
                user_id: userId
            }, function(response) {
                if(response.success) {
                    btn.closest('td').append('<span style="color:green;"> ' + metzler_webshield_ajax.i18n.deleted_ghost + '</span>');
                    btn.remove();
                    fetchLogs();
                } else {
                    showToast(response.data.message || metzler_webshield_ajax.i18n.delete_error, 'error');
                    btn.prop('disabled', false).text(metzler_webshield_ajax.i18n.delete_user);
                }
            });
        });
    });

    $(document).on('click', '.metzler-webshield-auto-submit', function(e) {
        e.preventDefault();
        const card = $('#metzler-webshield-auto-submit-card');
        const choice = $(this).data('choice');
        card.find('button').prop('disabled', true);
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_auto_submit_choice',
            choice: choice
        }, function(response) {
            if (response.success) {
                card.slideUp();
                $('#metzler-webshield-setting-auto-submit').val(choice === 'once' ? 'ask' : choice);
                if (choice !== 'never') showToast(metzler_webshield_ajax.i18n.auto_submit_started);
            } else {
                card.find('button').prop('disabled', false);
            }
        });
    });

    $(document).on('click', '.metzler-webshield-q-lab', function(e) {
        e.preventDefault();
        const btn = $(this);
        const path = btn.data('path');
        const i18n = metzler_webshield_ajax.i18n;
        showConfirm(i18n.lab_confirm.replace('%s', path), function(note) {
            btn.prop('disabled', true).text(i18n.lab_sending);
            $.post(metzler_webshield_ajax.ajax_url, {
                _wpnonce: metzler_webshield_ajax.nonce,
                action: 'metzler_webshield_submit_sample',
                path: path,
                note: note || ''
            }, function(response) {
                if (response.success) {
                    btn.replaceWith('<span class="metzler-webshield-lab-pending" style="color:#2271b1;"> ' + escapeHtml(i18n.lab_sent) + '</span>');
                    fetchLogs();
                } else {
                    showToast((response.data && response.data.message) || i18n.lab_error, 'error');
                    btn.prop('disabled', false).text(i18n.lab_send);
                }
            }).fail(function() {
                showToast(i18n.lab_error, 'error');
                btn.prop('disabled', false).text(i18n.lab_send);
            });
        }, i18n.lab_title, { note: true, noteLabel: i18n.lab_note });
    });

    $(document).on('click', '.metzler-webshield-q-move', function(e) {
        e.preventDefault();
        const btn = $(this);
        const path = btn.data('path');
        btn.text(metzler_webshield_ajax.i18n.moving);
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_quarantine_file',
            path: path
        }, function(response) {
            if(response.success) {
                btn.closest('td').append('<span style="color:green;"> ' + metzler_webshield_ajax.i18n.moved_quarantine + '</span>');
                btn.siblings('.metzler-webshield-q-safe').remove();
                btn.remove();
                loadQuarantine();
                fetchLogs();
            } else {
                showToast(response.data.message || metzler_webshield_ajax.i18n.move_error, 'error');
                btn.text(metzler_webshield_ajax.i18n.move_to_quarantine);
            }
        });
    });

    // --- Tab Switching & Deep Linking ---
    function normalizeTabId(rawId) {
        if (!rawId) return '';
        var clean = String(rawId).replace(/^#/, '').trim().toLowerCase();
        var aliases = {
            'overview': 'tab-dashboard',
            'dashboard': 'tab-dashboard',
            'tab-overview': 'tab-dashboard',
            'tab-dashboard': 'tab-dashboard',
            'log': 'tab-logs',
            'logs': 'tab-logs',
            'tab-log': 'tab-logs',
            'tab-logs': 'tab-logs',
            'quarantine': 'tab-quarantine',
            'tab-quarantine': 'tab-quarantine',
            'setting': 'tab-settings',
            'settings': 'tab-settings',
            'tab-setting': 'tab-settings',
            'tab-settings': 'tab-settings',
            'license': 'tab-license',
            'licence': 'tab-license',
            'tab-license': 'tab-license',
            'tab-licence': 'tab-license'
        };

        if (aliases[clean]) {
            return aliases[clean];
        }

        if (clean.indexOf('tab-') !== 0) {
            clean = 'tab-' + clean;
        }
        return clean;
    }

    function switchTab(targetTab, updateHash) {
        var normalized = normalizeTabId(targetTab);
        var tabContent = $('#' + normalized);
        var tabLink = $('.metzler-webshield-tab-link[data-tab="' + normalized + '"]');

        if (tabContent.length === 0) {
            return false;
        }

        $('.metzler-webshield-tab-link').removeClass('nav-tab-active');
        tabLink.addClass('nav-tab-active');

        $('.metzler-webshield-tab-content').hide();
        tabContent.show();

        if (updateHash !== false) {
            if (window.history && window.history.replaceState) {
                var newUrl = window.location.pathname + window.location.search + '#' + normalized;
                window.history.replaceState(null, '', newUrl);
            } else {
                window.location.hash = normalized;
            }
        }

        if (normalized === 'tab-logs') {
            fetchLogs();
        }

        if (normalized === 'tab-quarantine') {
            loadQuarantine();
        }

        return true;
    }

    $('.metzler-webshield-tab-link').on('click', function(e) {
        e.preventDefault();
        var targetTab = $(this).data('tab') || $(this).attr('href');
        switchTab(targetTab, true);
    });

    $(document).on('click', 'a[href^="#tab-"], a[href^="#logs"], a[href^="#quarantine"], a[href^="#settings"], a[href^="#license"], a[href^="#overview"]', function(e) {
        var href = $(this).attr('href');
        if (switchTab(href, true)) {
            e.preventDefault();
        }
    });

    // Check initial tab on page load
    function checkInitialTab() {
        if (window.location.hash) {
            switchTab(window.location.hash, false);
        } else {
            var urlParams = new URLSearchParams(window.location.search);
            if (urlParams.has('tab')) {
                switchTab(urlParams.get('tab'), false);
            }
        }
    }
    checkInitialTab();
    fetchLogs();

    // Listen for browser back/forward or manual hash change
    $(window).on('hashchange', function() {
        if (window.location.hash) {
            switchTab(window.location.hash, false);
        }
    });

    // --- Quarantine ---
    function loadQuarantine() {
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_get_quarantine'
        }, function(response) {
            if(response.success && response.data.files) {
                const tbody = $('#metzler-webshield-quarantine-body');
                tbody.empty();
                if(response.data.files.length === 0) {
                    tbody.append('<tr><td colspan="3">' + metzler_webshield_ajax.i18n.quarantine_empty + '</td></tr>');
                    return;
                }
                
                response.data.files.forEach(function(f) {
                    let html = '<tr>';
                    html += '<td>' + escapeHtml(f.time) + '</td>';
                    html += '<td>' + escapeHtml(f.original_path) + '</td>';
                    html += '<td>';
                    html += '<button type="button" class="button button-small metzler-webshield-q-restore" data-id="' + escapeHtml(f.id) + '">' + metzler_webshield_ajax.i18n.restore + '</button> ';
                    html += '<button type="button" class="button button-small metzler-webshield-q-delete" data-id="' + escapeHtml(f.id) + '" style="color:#d63638;">' + metzler_webshield_ajax.i18n.delete_permanent + '</button>';
                    if (f.lab_ok) {
                        html += ' <button type="button" class="button button-small metzler-webshield-q-lab" data-path="' + escapeHtml(f.original_path) + '">' + metzler_webshield_ajax.i18n.lab_send + '</button>';
                    }
                    html += '</td></tr>';
                    tbody.append(html);
                });
            }
        });
    }

    $(document).on('click', '.metzler-webshield-q-restore', function() {
        const id = $(this).data('id');
        $(this).text(metzler_webshield_ajax.i18n.restoring);
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_quarantine_restore', id: id }, function(res) {
            if(res.success) {
                loadQuarantine();
                showToast(metzler_webshield_ajax.i18n.file_restored);
            }
        });
    });

    $(document).on('click', '.metzler-webshield-q-delete', function() {
        const id = $(this).data('id');
        showConfirm(metzler_webshield_ajax.i18n.confirm_delete, function() {
            $.post(metzler_webshield_ajax.ajax_url, {
                _wpnonce: metzler_webshield_ajax.nonce,
                action: 'metzler_webshield_quarantine_delete', id: id }, function(res) {
                if(res.success) loadQuarantine();
            });
        });
    });
    
    // --- Settings ---
    // Home countries only matter to the location check, the mode "always" confirms every sign-in
    $('#metzler-webshield-setting-geo-mode').on('change', function() {
        const always = $(this).val() === 'always';
        $('.metzler-webshield-geo-mode-always').toggle(always);
        $('.metzler-webshield-geo-mode-location').toggle(!always);
    });

    $('#btn-save-settings').on('click', function() {
        const btn = $(this);
        const fimEnabled = $('#metzler-webshield-setting-fim').is(':checked') ? '1' : '0';
        const coreEnabled = $('#metzler-webshield-setting-core').is(':checked') ? '1' : '0';
        const filesEnabled = $('#metzler-webshield-setting-files').is(':checked') ? '1' : '0';
        const databaseEnabled = $('#metzler-webshield-setting-database').is(':checked') ? '1' : '0';
        const updatesEnabled = $('#metzler-webshield-setting-updates').is(':checked') ? '1' : '0';
        const pluginsEnabled = $('#metzler-webshield-setting-plugins').is(':checked') ? '1' : '0';
        const wafEnabled = $('#metzler-webshield-setting-waf').is(':checked') ? '1' : '0';
        const xmlrpcDisabled = $('#metzler-webshield-setting-xmlrpc').is(':checked') ? '1' : '0';
        const ratelimitEnabled = $('#metzler-webshield-setting-ratelimit').is(':checked') ? '1' : '0';
        const telemetryEnabled = $('#metzler-webshield-setting-telemetry').is(':checked') ? '1' : '0';
        const autoSubmit = $('#metzler-webshield-setting-auto-submit').val() || 'ask';
        const geoLogin = $('#metzler-webshield-setting-geo-login').is(':checked') ? '1' : '0';
        const geoMode = $('#metzler-webshield-setting-geo-mode').val() || 'location';
        const geoScope = $('#metzler-webshield-setting-geo-scope').val() || 'admins';
        const geoCountries = $('#metzler-webshield-setting-geo-countries').val() || '';
        const adminApproval = $('#metzler-webshield-setting-admin-approval').is(':checked') ? '1' : '0';
        btn.prop('disabled', true);
        
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_save_settings',
            enable_fim: fimEnabled,
            enable_core: coreEnabled,
            enable_files: filesEnabled,
            enable_database: databaseEnabled,
            alert_level: $('#metzler-webshield-setting-alert-level').val(),
            alert_email: $('#metzler-webshield-setting-alert-email').val(),
            enable_updates: updatesEnabled,
            enable_plugins: pluginsEnabled,
            enable_waf: wafEnabled,
            disable_xmlrpc: xmlrpcDisabled,
            enable_ratelimit: ratelimitEnabled,
            enable_telemetry: telemetryEnabled,
            auto_submit: autoSubmit,
            geo_login: geoLogin,
            geo_mode: geoMode,
            geo_scope: geoScope,
            geo_countries: geoCountries,
            admin_approval: adminApproval,
            trusted_ips: $('#metzler-webshield-setting-trusted-ips').val() || '',
            trusted_agents: $('#metzler-webshield-setting-trusted-agents').val() || ''
        }, function(res) {
            btn.prop('disabled', false);
            if(res.success) {
                $('#settings-save-feedback').show().fadeOut(3000);
                // Entries that were not taken stay visible instead of vanishing with a reload
                const rejected = (res.data && res.data.trusted_rejected) || [];
                if (rejected.length) {
                    $('#trusted-clients-feedback').text(metzler_webshield_ajax.i18n.trusted_rejected + ' ' + rejected.join(', ')).show();
                    $('html, body').animate({ scrollTop: $('#trusted-clients-feedback').offset().top - 120 }, 200);
                    return;
                }
                setTimeout(function(){ location.reload(); }, 1000); // Reload to show MU-plugin status
            }
        });
    });
    
    $('#btn-extended-protection').on('click', function(e) {
        e.preventDefault();
        const btn = $(this);
        const enable = String(btn.data('enable'));
        const feedback = $('#extended-protection-feedback');
        if (enable !== '1' && !confirm(metzler_webshield_ajax.i18n.confirm_disable_extended)) {
            return;
        }
        btn.prop('disabled', true);

        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_extended_protection',
            enable: enable
        }, function(res) {
            if (res.success) {
                location.reload();
                return;
            }
            btn.prop('disabled', false);
            feedback.css('color', 'red').text(res.data && res.data.message ? res.data.message : metzler_webshield_ajax.i18n.generic_error);
        }).fail(function() {
            btn.prop('disabled', false);
            feedback.css('color', 'red').text(metzler_webshield_ajax.i18n.request_error);
        });
    });

    $('#btn-rebuild-fim').on('click', function(e) {
        e.preventDefault();
        const btn = $(this);
        const feedback = $('#fim-rebuild-feedback');
        btn.prop('disabled', true);
        feedback.text(metzler_webshield_ajax.i18n.reading_files);
        
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_create_baseline'
        }, function(res) {
            btn.prop('disabled', false);
            if(res.success) {
                feedback.css('color', 'green').text(metzler_webshield_ajax.i18n.success + res.data.message);
                setTimeout(() => feedback.text(''), 4000);
            } else {
                feedback.css('color', 'red').text(metzler_webshield_ajax.i18n.read_error);
            }
        });
    });

    // --- Licensing ---
    $('#metzler-webshield-license-email').on('keypress', function(e) {
        if (e.which === 13) {
            e.preventDefault();
            $('#btn-request-license').click();
        }
    });

    $('#metzler-webshield-license-token').on('keypress', function(e) {
        if (e.which === 13) {
            e.preventDefault();
            $('#btn-verify-license').click();
        }
    });

    $('#btn-request-license').on('click', function() {
        const btn = $(this);
        const email = $('#metzler-webshield-license-email').val();
        const feedback = $('#license-request-feedback');

        if (!email) {
            feedback.css('color', 'red').text(metzler_webshield_ajax.i18n.enter_email);
            return;
        }

        btn.prop('disabled', true).text(metzler_webshield_ajax.i18n.requesting);
        feedback.text('');

        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_request_license',
            email: email
        }, function(res) {
            btn.prop('disabled', false).text(metzler_webshield_ajax.i18n.request_key);
            if (res.success) {
                feedback.css('color', 'green').text(res.data.message);
            } else {
                feedback.css('color', 'red').text(res.data.message || metzler_webshield_ajax.i18n.request_error);
            }
        });
    });

    $('#btn-verify-license').on('click', function() {
        const btn = $(this);
        const token = $('#metzler-webshield-license-token').val();
        const email = $('#metzler-webshield-license-email').val();
        const telemetry = $('#metzler-webshield-license-telemetry').is(':checked') ? '1' : '0';
        const feedback = $('#license-verify-feedback');

        if (!token) {
            feedback.css('color', 'red').text(metzler_webshield_ajax.i18n.enter_key);
            return;
        }

        btn.prop('disabled', true).text(metzler_webshield_ajax.i18n.verifying);
        feedback.text('');

        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_verify_license',
            token: token,
            email: email,
            telemetry: telemetry
        }, function(res) {
            if (res.success) {
                feedback.css('color', 'green').text(res.data.message);
                setTimeout(function(){ location.reload(); }, 1500);
            } else {
                btn.prop('disabled', false).text(metzler_webshield_ajax.i18n.verify_license);
                feedback.css('color', 'red').text(res.data.message || metzler_webshield_ajax.i18n.invalid_key);
            }
        });
    });

    $(document).on('click', '#btn-recheck-license, .btn-recheck-license', function() {
        const btn = $(this);
        const feedback = btn.siblings('.metzler-webshield-action-feedback');
        btn.prop('disabled', true).text(metzler_webshield_ajax.i18n.rechecking);
        
        $.post(metzler_webshield_ajax.ajax_url, {
            _wpnonce: metzler_webshield_ajax.nonce,
            action: 'metzler_webshield_recheck_license'
        }, function(res) {
            if (res.success) {
                feedback.css('color', 'green').text(metzler_webshield_ajax.i18n.license_valid);
                setTimeout(function(){ location.reload(); }, 1200);
            } else if (res.data && res.data.kept) {
                // Cloud unreachable: still connected, nothing changed
                showToast(res.data.message, 'error');
            } else {
                showToast(metzler_webshield_ajax.i18n.license_invalid, 'error');
                setTimeout(function(){ location.reload(); }, 2000);
            }
        });
    });

    $(document).on('click', '#btn-remove-license, .btn-remove-license', function() {
        showConfirm(metzler_webshield_ajax.i18n.confirm_remove, function() {
            $.post(metzler_webshield_ajax.ajax_url, {
                _wpnonce: metzler_webshield_ajax.nonce,
                action: 'metzler_webshield_remove_license'
            }, function(res) {
                location.reload();
            });
        });
    });
    // --- Global attack statistics chart (data only on connected sites, see view-dashboard.php) ---
    function renderGlobalAttacksChart(data) {
        var canvas = document.getElementById('metzlerGlobalAttacksChart');
        var loader = document.getElementById('metzler-chart-loader');
        if (!canvas || !loader) return;

        if (!data || !data.labels || data.labels.length === 0) {
            loader.textContent = metzler_webshield_ajax.i18n.stats_error;
            return;
        }
        loader.style.display = 'none';

        // Convert API UTC timestamps to the admin's local browser timezone
        var displayLabels = data.labels;
        if (data.timestamps && data.timestamps.length > 0) {
            displayLabels = data.timestamps.map(function(ts) {
                return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            });
        }

        new Chart(canvas.getContext('2d'), {
            type: 'line',
            data: {
                labels: displayLabels,
                datasets: [{
                    label: metzler_webshield_ajax.i18n.blocked_attacks,
                    data: data.data,
                    backgroundColor: 'rgba(0, 163, 42, 0.1)',
                    borderColor: 'rgba(0, 163, 42, 1)',
                    borderWidth: 2,
                    pointRadius: 2,
                    pointBackgroundColor: 'rgba(0, 163, 42, 1)',
                    fill: true,
                    tension: 0.3
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false },
                    tooltip: { mode: 'index', intersect: false }
                },
                scales: {
                    y: { beginAtZero: true, ticks: { precision: 0 } },
                    x: { grid: { display: false } }
                }
            }
        });
    }
    if (typeof window.metzler_webshield_global_stats !== 'undefined') {
        renderGlobalAttacksChart(window.metzler_webshield_global_stats);
    }

    // Initial Load handled via PHP SSR for better performance
});







