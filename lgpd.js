// Script para gerenciamento de Cookies e LGPD
document.addEventListener("DOMContentLoaded", function() {
    const style = document.createElement('style');
    style.innerHTML = `
        #lgpd-banner {
            position: fixed;
            bottom: 20px;
            left: 50%;
            transform: translateX(-50%);
            width: 90%;
            max-width: 800px;
            background: white;
            padding: 20px;
            border-radius: 16px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.15);
            border: 1px solid var(--border);
            z-index: 10000;
            display: flex;
            flex-direction: column;
            gap: 15px;
            font-family: var(--font-main);
            transition: opacity 0.3s ease;
        }
        @media(min-width: 768px) {
            #lgpd-banner {
                flex-direction: row;
                align-items: center;
                justify-content: space-between;
            }
        }
        .lgpd-text { font-size: 0.85rem; color: var(--text-main); line-height: 1.5; }
        .lgpd-text a { color: var(--primary); text-decoration: underline; font-weight: 600; }
        .lgpd-buttons { display: flex; gap: 10px; flex-shrink: 0; }
        
        #lgpd-trigger-btn {
            position: fixed;
            bottom: 20px;
            left: 20px;
            width: 45px;
            height: 45px;
            border-radius: 50%;
            background: white;
            border: 1px solid var(--border);
            box-shadow: 0 4px 15px rgba(0,0,0,0.08);
            z-index: 9999;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.2rem;
            transition: 0.3s;
        }
        #lgpd-trigger-btn:hover {
            transform: scale(1.1) rotate(15deg);
            background: var(--primary-light);
            border-color: var(--primary);
        }
    `;
    document.head.appendChild(style);

    function showBanner() {
        if (document.getElementById("lgpd-banner")) return;
        
        const banner = document.createElement("div");
        banner.id = "lgpd-banner";
        banner.innerHTML = `
            <div class="lgpd-text">
                Nós utilizamos cookies para melhorar sua experiência, analisar o tráfego e garantir a segurança dos seus dados sensíveis. 
                Ao continuar, você concorda com nossa <a href="politica-privacidade.html">Política de Privacidade</a> e <a href="termos-uso.html">Termos de Uso</a>.
            </div>
            <div class="lgpd-buttons">
                <button id="btn-reject-cookies" class="btn btn-outline" style="padding: 0.5rem 1rem; font-size: 0.85rem;">Recusar</button>
                <button id="btn-accept-cookies" class="btn btn-primary" style="padding: 0.5rem 1rem; font-size: 0.85rem;">Aceitar Todos</button>
            </div>
        `;
        document.body.appendChild(banner);

        document.getElementById("btn-accept-cookies").onclick = function() {
            localStorage.setItem("lgpd_cookie_consent", "accepted");
            localStorage.setItem("lgpd_consent_date", new Date().toISOString());
            banner.style.opacity = '0';
            setTimeout(() => {
                banner.remove();
                showTriggerButton();
            }, 300);
        };
        
        document.getElementById("btn-reject-cookies").onclick = function() {
            localStorage.setItem("lgpd_cookie_consent", "rejected");
            localStorage.setItem("lgpd_consent_date", new Date().toISOString());
            banner.style.opacity = '0';
            setTimeout(() => {
                banner.remove();
                showTriggerButton();
            }, 300);
        };
    }

    function showTriggerButton() {
        if (document.getElementById("lgpd-trigger-btn")) return;
        
        const trigger = document.createElement("button");
        trigger.id = "lgpd-trigger-btn";
        trigger.innerHTML = "🛡️";
        trigger.title = "Preferências de Privacidade (LGPD)";
        trigger.onclick = function() {
            trigger.remove();
            showBanner();
        };
        document.body.appendChild(trigger);
    }

    // Inicialização
    if (!localStorage.getItem("lgpd_cookie_consent")) {
        showBanner();
    } else {
        showTriggerButton();
    }
});
