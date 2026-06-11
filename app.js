(function () {
    // ===== CHAVE DE SEGURANÇA E PARÂMETROS =====
    const KEYS = {
        users: 'neurolink_users',
        currentSession: 'neurolink_current_session',
        appointments: 'neurolink_appointments',
        moodHistory: 'neurolink_mood_history',
        clinicalNotes: 'neurolink_clinical_notes',
        auditLogs: 'neurolink_audit_logs',
        consentLog: 'neurolink_consent_log'
    };

    // Administrador Master cadastrado com hash SHA-256 da senha 'admin123'
    const ADMIN = {
        id: 'admin-master',
        name: 'Administrador Master',
        email: 'admin@link.com',
        passwordHash: '240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9', // admin123
        type: 'Admin',
        status: 'Ativo'
    };

    // ===== FUNÇÃO PURE JS SHA-256 HASH (COMPATIBILIDADE OFFLINE E FILE://) =====
    function sha256(ascii) {
        function rightRotate(value, amount) {
            return (value >>> amount) | (value << (32 - amount));
        }
        var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
            h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
        var k = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        ];

        var originalLength = ascii.length;
        ascii += '\x80';
        while (ascii.length % 64 !== 56) {
            ascii += '\x00';
        }
        
        var words = [];
        for (var i = 0; i < ascii.length; i++) {
            var charCode = ascii.charCodeAt(i);
            words[i >> 2] |= charCode << ((3 - i) % 4) * 8;
        }
        
        var bitLength = originalLength * 8;
        words[words.length] = Math.floor(bitLength / 0x100000000);
        words[words.length] = bitLength & 0xffffffff;
        
        for (var j = 0; j < words.length; j += 16) {
            var w = words.slice(j, j + 16);
            for (var i = 16; i < 64; i++) {
                var w15 = w[i - 15], w2 = w[i - 2];
                var s0 = rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3);
                var s1 = rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
            }
            
            var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
            for (var i = 0; i < 64; i++) {
                var S1 = rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25);
                var ch = (e & f) ^ ((~e) & g);
                var temp1 = (h + S1 + ch + k[i] + w[i]) | 0;
                var S0 = rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22);
                var maj = (a & b) ^ (a & c) ^ (b & c);
                var temp2 = (S0 + maj) | 0;
                
                h = g;
                g = f;
                f = e;
                e = (d + temp1) | 0;
                d = c;
                c = b;
                b = a;
                a = (temp1 + temp2) | 0;
            }
            
            h0 = (h0 + a) | 0;
            h1 = (h1 + b) | 0;
            h2 = (h2 + c) | 0;
            h3 = (h3 + d) | 0;
            h4 = (h4 + e) | 0;
            h5 = (h5 + f) | 0;
            h6 = (h6 + g) | 0;
            h7 = (h7 + h) | 0;
        }
        
        var hashValues = [h0, h1, h2, h3, h4, h5, h6, h7];
        var hex = '';
        for (var i = 0; i < 8; i++) {
            var word = hashValues[i];
            for (var byteIdx = 3; byteIdx >= 0; byteIdx--) {
                var b = (word >>> (byteIdx * 8)) & 0xff;
                hex += (b < 16 ? '0' : '') + b.toString(16);
            }
        }
        return hex;
    }

    // ===== SANITIZAÇÃO DE HTML CONTRA XSS =====
    function escapeHTML(str) {
        if (typeof str !== 'string') return str;
        return str
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#x27;')
            .replace(/\//g, '&#x2F;');
    }


    // ===== CAMADA DE SERVIÇOS ASSÍNCRONOS (SIMULAÇÃO DE REDE) =====
    const normalize = (value) => String(value || '')
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .toLowerCase()
        .trim();
        
    const API_BASE = 'http://localhost:3000/api';
    let useLocalFallback = null;

    const DEFAULT_USERS = [
        {
            id: 'psico-amanda',
            name: 'Dra. Amanda Silva',
            email: 'amanda@link.com',
            passwordHash: '8e6c757c66a4f9104b9015c71184ff7ebc528f80459c043e06227db0b5a19854', // sha256 for 'psico123'
            type: 'Psicólogo',
            status: 'Ativo',
            specialty: 'Terapia Cognitivo-Comportamental (TCC)',
            bio: 'Especialista em desenvolvimento de jovens e adolescentes.',
            crp: 'CRP-06/12345',
            createdAt: new Date().toISOString()
        },
        {
            id: 'psico-fernanda',
            name: 'Dra. Fernanda Costa',
            email: 'fernanda@link.com',
            passwordHash: '8e6c757c66a4f9104b9015c71184ff7ebc528f80459c043e06227db0b5a19854',
            type: 'Psicólogo',
            status: 'Ativo',
            specialty: 'Psicanálise Clínica',
            bio: 'Experiência em acolhimento e escuta qualificada de conflitos escolares.',
            crp: 'CRP-06/67890',
            createdAt: new Date().toISOString()
        },
        {
            id: 'psico-lucas',
            name: 'Dr. Lucas Santos',
            email: 'lucas@link.com',
            passwordHash: '8e6c757c66a4f9104b9015c71184ff7ebc528f80459c043e06227db0b5a19854',
            type: 'Psicólogo',
            status: 'Ativo',
            specialty: 'Análise do Comportamento',
            bio: 'Dedicação no apoio a ansiedade de provas e orientação de carreira.',
            crp: 'CRP-06/54321',
            createdAt: new Date().toISOString()
        }
    ];

    function readJSON(key, fallback) {
        try {
            const raw = localStorage.getItem(key);
            if (key === KEYS.users) {
                let list = raw ? JSON.parse(raw) : [];
                if (!Array.isArray(list) || list.length === 0) {
                    localStorage.setItem(KEYS.users, JSON.stringify(DEFAULT_USERS));
                    return DEFAULT_USERS;
                }
            }
            return raw ? JSON.parse(raw) : fallback;
        } catch (error) {
            return fallback;
        }
    }

    function writeJSON(key, value) {
        localStorage.setItem(key, JSON.stringify(value));
        return value;
    }

    async function apiFetch(path, options = {}) {
        if (useLocalFallback === true) {
            throw new Error('FALLBACK_TO_LOCAL');
        }

        options.credentials = 'include';
        options.headers = {
            'Content-Type': 'application/json',
            ...(options.headers || {})
        };
        
        try {
            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), 1000);
            options.signal = controller.signal;

            const res = await fetch(`${API_BASE}${path}`, options);
            clearTimeout(timeoutId);

            if (res.status === 401 || res.status === 403) {
                const pathName = window.location.pathname.split('/').pop();
                const publicPages = ['login.html', 'index.html', 'cadastro.html', 'emergencia.html', 'recursos.html', 'termos-uso.html', 'politica-privacidade.html', ''];
                if (!publicPages.includes(pathName)) {
                    sessionStorage.removeItem(KEYS.currentSession);
                    window.location.href = 'login.html';
                }
            }
            
            const data = await res.json();
            if (!res.ok) {
                throw new Error(data.error || 'Erro na requisição');
            }
            useLocalFallback = false;
            return data;
        } catch (error) {
            const isNetworkError = error.name === 'AbortError' || error instanceof TypeError || error.message.includes('fetch') || error.message.includes('NetworkError') || error.message.includes('Failed to fetch');
            if (isNetworkError && useLocalFallback !== false) {
                console.warn(`Âncora API: Servidor inacessível em ${path}. Ativando modo local.`);
                useLocalFallback = true;
                throw new Error('FALLBACK_TO_LOCAL');
            }
            console.error(`Erro na API (${path}):`, error);
            throw error;
        }
    }

    // Serviço de Acessos
    async function getUsers() {
        try {
            return await apiFetch('/users');
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                return readJSON(KEYS.users, []);
            }
            throw e;
        }
    }

    async function getPsychologists() {
        try {
            return await apiFetch('/psychologists');
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const users = readJSON(KEYS.users, []);
                return users.filter(u => u.type === 'Psicólogo' || u.type === 'Psicologo').map(p => ({
                    id: p.id,
                    name: p.name,
                    specialty: p.specialty || 'Psicologia Escolar',
                    bio: p.bio || '',
                    crp: p.crp || ''
                }));
            }
            throw e;
        }
    }

    async function saveUser(userData) {
        try {
            return await apiFetch('/auth/register', {
                method: 'POST',
                body: JSON.stringify(userData)
            });
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const users = readJSON(KEYS.users, []);
                const cleanEmail = String(userData.email || '').trim().toLowerCase();
                
                if (!cleanEmail || !userData.password || !userData.name || !userData.type) {
                    throw new Error('Preencha nome, e-mail, senha e perfil.');
                }
                
                if (users.some(user => normalize(user.email) === normalize(cleanEmail)) || normalize(cleanEmail) === normalize(ADMIN.email)) {
                    throw new Error('Este e-mail já está cadastrado.');
                }

                const passHash = sha256(userData.password);
                const newUser = {
                    id: `USR-${Date.now()}`,
                    name: escapeHTML(userData.name),
                    email: cleanEmail,
                    passwordHash: passHash,
                    type: userData.type,
                    status: 'Ativo',
                    createdAt: new Date().toISOString(),
                    grade: userData.grade ? escapeHTML(userData.grade) : undefined,
                    age: userData.age ? parseInt(userData.age) : undefined,
                    school: userData.school ? escapeHTML(userData.school) : undefined,
                    guardian: userData.guardian ? escapeHTML(userData.guardian) : undefined,
                    relation: userData.relation ? escapeHTML(userData.relation) : undefined,
                    crp: userData.crp ? escapeHTML(userData.crp) : undefined,
                    specialty: userData.specialty ? escapeHTML(userData.specialty) : undefined,
                    bio: userData.bio ? escapeHTML(userData.bio) : undefined
                };

                users.push(newUser);
                writeJSON(KEYS.users, users);
                logEvent('CADASTRO_USUARIO', newUser.email, 'Sucesso');
                return newUser;
            }
            throw e;
        }
    }

    async function updateUser(id, patch) {
        try {
            return await apiFetch(`/users/${id}`, {
                method: 'PUT',
                body: JSON.stringify(patch)
            });
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const users = readJSON(KEYS.users, []);
                const index = users.findIndex(user => user.id === id);
                if (index === -1) throw new Error('Usuário não encontrado.');
                
                if (patch.password) {
                    patch.passwordHash = sha256(patch.password);
                    delete patch.password;
                }

                const cleanPatch = {};
                for (let key in patch) {
                    if (typeof patch[key] === 'string' && key !== 'passwordHash') {
                        cleanPatch[key] = escapeHTML(patch[key]);
                    } else {
                        cleanPatch[key] = patch[key];
                    }
                }

                users[index] = { ...users[index], ...cleanPatch };
                writeJSON(KEYS.users, users);
                return users[index];
            }
            throw e;
        }
    }

    async function deleteUser(id) {
        try {
            return await apiFetch(`/users/${id}`, {
                method: 'DELETE'
            });
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const users = readJSON(KEYS.users, []);
                const filtered = users.filter(user => user.id !== id);
                writeJSON(KEYS.users, filtered);
                return filtered;
            }
            throw e;
        }
    }

    async function authenticate(email, password, role) {
        try {
            const session = await apiFetch('/auth/login', {
                method: 'POST',
                body: JSON.stringify({ email, password, type: role })
            });
            
            const sessionInfo = {
                id: session.id,
                name: session.name,
                email: session.email,
                type: session.type,
                loginAt: new Date().toISOString()
            };
            
            sessionStorage.setItem(KEYS.currentSession, JSON.stringify(sessionInfo));
            return sessionInfo;
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const cleanEmail = String(email || '').trim().toLowerCase();
                const inputHash = sha256(String(password || '').trim());
                
                const isAdmin = cleanEmail === ADMIN.email && inputHash === ADMIN.passwordHash;
                let user = null;
                if (isAdmin) {
                    user = ADMIN;
                } else {
                    const users = readJSON(KEYS.users, []);
                    user = users.find(item =>
                        normalize(item.email) === normalize(cleanEmail) &&
                        item.passwordHash === inputHash &&
                        normalize(item.status || 'Ativo') === 'ativo'
                    );
                }

                if (!user) {
                    return null;
                }

                if (!isAdmin) {
                    if (role && role !== 'Admin' && normalize(user.type) !== normalize(role)) {
                        return null;
                    }
                }

                const sessionInfo = {
                    id: user.id,
                    name: user.name,
                    email: user.email,
                    type: user.type,
                    loginAt: new Date().toISOString()
                };

                sessionStorage.setItem(KEYS.currentSession, JSON.stringify(sessionInfo));
                return sessionInfo;
            }
            throw e;
        }
    }

    function currentSession() {
        const raw = sessionStorage.getItem(KEYS.currentSession);
        return raw ? JSON.parse(raw) : null;
    }

    function requireAuth(roles) {
        const session = currentSession();
        const allowed = Array.isArray(roles) ? roles.map(normalize) : [];
        if (!session || (allowed.length && !allowed.includes(normalize(session.type)))) {
            alert('Acesso negado. Por favor, realize o login para acessar esta área.');
            window.location.href = 'login.html';
            return null;
        }
        if (window.location.protocol !== 'https:' && window.location.hostname !== 'localhost' && window.location.hostname !== '127.0.0.1') {
            console.warn('Âncora Security: Conexão não segura detectada. Recomenda-se o uso exclusivo de HTTPS.');
        }
        return session;
    }

    async function logout() {
        try {
            await apiFetch('/auth/logout', { method: 'POST' });
        } catch (e) {
            console.warn('Erro ao notificar logout no servidor:', e);
        }
        sessionStorage.removeItem(KEYS.currentSession);
        window.location.href = 'index.html';
    }

    // Serviço de Consultas
    async function getAppointments() {
        try {
            const list = await apiFetch('/appointments');
            return list.map(apt => ({
                id: apt.id,
                studentName: apt.student?.name || apt.studentName || 'Estudante',
                school: apt.school || 'Não informada',
                age: apt.age || 0,
                grade: apt.grade || '---',
                guardian: apt.guardian || '---',
                relation: apt.relation || '---',
                data: apt.date,
                hora: apt.time,
                modalidade: apt.modality,
                psicologo: apt.psychologist?.name || 'Psicólogo',
                comentarioCrip: apt.comment || '',
                protocolo: apt.protocol,
                status: apt.status,
                createdAt: apt.createdAt
            }));
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                return readJSON(KEYS.appointments, []);
            }
            throw e;
        }
    }

    async function saveAppointment(data) {
        try {
            const psicos = await apiFetch('/psychologists');
            const matched = psicos.find(p => normalize(p.name).includes(normalize(data.psicologo)));
            if (!matched) {
                throw new Error(`Psicólogo "${data.psicologo}" não encontrado no sistema.`);
            }
            
            const payload = {
                date: data.data,
                time: data.hora,
                modality: data.modalidade,
                psychologistId: matched.id,
                comment: data.comentario || ''
            };

            const res = await apiFetch('/appointments', {
                method: 'POST',
                body: JSON.stringify(payload)
            });

            const receipt = {
                id: res.id,
                protocolo: res.protocol,
                data: res.date,
                hora: res.time,
                psicologo: data.psicologo,
                status: res.status
            };
            sessionStorage.setItem('neurolink_appointment_receipt', JSON.stringify(receipt));
            return receipt;
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const appointments = readJSON(KEYS.appointments, []);
                const newApt = {
                    id: `APT-${Date.now()}`,
                    studentName: data.studentName,
                    school: data.school,
                    age: parseInt(data.age) || 0,
                    grade: data.grade,
                    guardian: data.guardian,
                    relation: data.relation,
                    data: data.data,
                    hora: data.hora,
                    modalidade: data.modalidade,
                    psicologo: data.psicologo,
                    comentarioCrip: data.comentario || '',
                    protocolo: `#NL-${Math.floor(1000 + Math.random() * 9000)}`,
                    status: 'Agendada',
                    createdAt: new Date().toISOString()
                };
                appointments.push(newApt);
                writeJSON(KEYS.appointments, appointments);
                sessionStorage.setItem('neurolink_appointment_receipt', JSON.stringify(newApt));
                return newApt;
            }
            throw e;
        }
    }

    async function updateAppointment(id, patch) {
        try {
            const payload = {};
            if (patch.data) payload.date = patch.data;
            if (patch.hora) payload.time = patch.hora;
            if (patch.modalidade) payload.modality = patch.modalidade;
            if (patch.status) payload.status = patch.status;

            const res = await apiFetch(`/appointments/${id}`, {
                method: 'PUT',
                body: JSON.stringify(payload)
            });

            return {
                id: res.id,
                status: res.status,
                data: res.date,
                hora: res.time
            };
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const appointments = readJSON(KEYS.appointments, []);
                const index = appointments.findIndex(item => item.id === id);
                if (index === -1) throw new Error('Consulta não encontrada.');
                
                const cleanPatch = {};
                for (let key in patch) {
                    if (typeof patch[key] === 'string') {
                        cleanPatch[key] = escapeHTML(patch[key]);
                    } else {
                        cleanPatch[key] = patch[key];
                    }
                }

                appointments[index] = { ...appointments[index], ...cleanPatch };
                writeJSON(KEYS.appointments, appointments);
                return appointments[index];
            }
            throw e;
        }
    }

    async function cancelAppointment(id) {
        return updateAppointment(id, { status: 'Cancelada' });
    }

    async function activeAppointments() {
        const list = await getAppointments();
        return list.filter(item => item.status !== 'Cancelada');
    }

    // Serviço de Anotações Clínicas
    async function saveClinicalNotes(appointmentId, notes) {
        try {
            return await apiFetch(`/notes/${appointmentId}`, {
                method: 'POST',
                body: JSON.stringify({ notes })
            });
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const notesStore = readJSON(KEYS.clinicalNotes, {});
                notesStore[appointmentId] = {
                    notesContent: notes,
                    updatedBy: 'Profissional',
                    updatedAt: new Date().toISOString()
                };
                writeJSON(KEYS.clinicalNotes, notesStore);
                return true;
            }
            throw e;
        }
    }

    async function getClinicalNotes(appointmentId) {
        try {
            const res = await apiFetch(`/notes/${appointmentId}`);
            return res.notes || '';
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const notesStore = readJSON(KEYS.clinicalNotes, {});
                const record = notesStore[appointmentId];
                return record ? record.notesContent : '';
            }
            throw e;
        }
    }

    // Serviço de Humor do Aluno
    async function saveStudentMood(emoji) {
        try {
            return await apiFetch('/moods', {
                method: 'POST',
                body: JSON.stringify({ mood: emoji })
            });
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const session = currentSession();
                const moods = readJSON(KEYS.moodHistory, []);
                moods.push({
                    studentId: session ? session.id : 'anonimo',
                    mood: emoji,
                    timestamp: new Date().toISOString()
                });
                writeJSON(KEYS.moodHistory, moods);
                return true;
            }
            throw e;
        }
    }

    async function getStudentMoodHistory() {
        try {
            const list = await apiFetch('/moods/history');
            return list.map(item => ({
                timestamp: item.timestamp,
                emoji: item.mood
            }));
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const session = currentSession();
                const moods = readJSON(KEYS.moodHistory, []);
                const myMoods = moods.filter(m => m.studentId === (session ? session.id : ''));
                return myMoods.map(m => ({
                    timestamp: m.timestamp,
                    emoji: m.mood
                }));
            }
            throw e;
        }
    }

    async function getAggregatedSchoolMood() {
        try {
            const res = await apiFetch('/moods/aggregated');
            return {
                label: res.label,
                counts: res.counts || {}
            };
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const moods = readJSON(KEYS.moodHistory, []);
                const total = moods.length;
                if (total === 0) return { label: 'Estável 😐', counts: {} };

                const counts = {};
                moods.forEach(m => {
                    counts[m.mood] = (counts[m.mood] || 0) + 1;
                });

                let dominantEmoji = '😐';
                let max = 0;
                for (let emoji in counts) {
                    if (counts[emoji] > max) {
                        max = counts[emoji];
                        dominantEmoji = emoji;
                    }
                }

                let label = `Estável ${dominantEmoji}`;
                if (['😭', '😢', '😡', '😰'].includes(dominantEmoji)) {
                    label = `Atenção ${dominantEmoji}`;
                } else if (['😊', '😁', '🤩'].includes(dominantEmoji)) {
                    label = `Excelente ${dominantEmoji}`;
                }

                return {
                    label,
                    counts
                };
            }
            throw e;
        }
    }

    // Obter consentimento LGPD ativo
    async function getConsentInfo() {
        try {
            return await apiFetch('/privacy/consent');
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const session = currentSession();
                if (!session) return null;
                const logs = readJSON(KEYS.consentLog, []);
                const myLogs = logs.filter(l => l.userId === session.id || l.userEmail === session.email);
                return myLogs.length > 0 ? myLogs[myLogs.length - 1] : null;
            }
            return null;
        }
    }

    // Direito ao esquecimento (LGPD) - Wiping total
    async function deleteMyLocalData() {
        try {
            await apiFetch('/privacy/forget', {
                method: 'DELETE'
            });
        } catch (e) {
            if (e.message === 'FALLBACK_TO_LOCAL') {
                const session = currentSession();
                if (session) {
                    const userName = session.name;
                    const userId = session.id;

                    const appointments = readJSON(KEYS.appointments, []);
                    writeJSON(KEYS.appointments, appointments.filter(apt => normalize(apt.studentName) !== normalize(userName)));

                    const moods = readJSON(KEYS.moodHistory, []);
                    writeJSON(KEYS.moodHistory, moods.filter(m => m.studentId !== userId));

                    const deletedAptsIds = appointments.filter(apt => normalize(apt.studentName) === normalize(userName)).map(apt => apt.id);
                    const notesStore = readJSON(KEYS.clinicalNotes, {});
                    deletedAptsIds.forEach(id => { delete notesStore[id]; });
                    writeJSON(KEYS.clinicalNotes, notesStore);

                    const consents = readJSON(KEYS.consentLog, []);
                    writeJSON(KEYS.consentLog, consents.filter(c => c.userId !== userId && c.userEmail !== session.email));

                    const users = readJSON(KEYS.users, []);
                    writeJSON(KEYS.users, users.filter(u => u.id !== userId));
                }
            } else {
                throw e;
            }
        }
        sessionStorage.removeItem(KEYS.currentSession);
        window.location.href = 'index.html';
    }

    // Utilitário para descriptografar comentários na listagem
    function decryptComment(comment, studentName) {
        return comment || '';
    }

    // Registro local de log / auditoria (no console)
    function logEvent(action, user, status) {
        console.log(`[Auditoria Local]: ${action} por ${user} - Status: ${status}`);
    }

    // Exposição da API global
    window.AncoraApp = {
        KEYS,
        ADMIN,
        normalize,
        sha256,
        escapeHTML,
        encryptData: (t) => t,
        decryptData: (t) => t,
        decryptComment,
        getUsers,
        getPsychologists,
        saveUser,
        updateUser,

        deleteUser,
        authenticate,
        currentSession,
        requireAuth,
        logout,
        getAppointments,
        saveAppointment,
        updateAppointment,
        cancelAppointment,
        activeAppointments,
        saveClinicalNotes,
        getClinicalNotes,
        saveStudentMood,
        getStudentMoodHistory,
        getAggregatedSchoolMood,
        getConsentInfo,
        deleteMyLocalData,
        logEvent
    };
})();
