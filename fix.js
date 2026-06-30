require('dotenv').config();
const { Telegraf, session, Scenes, Markup } = require('telegraf');
const nodemailer = require('nodemailer');
const sqlite3 = require('sqlite3').verbose();
const { promisify } = require('util');
const crypto = require('crypto');
const { parsePhoneNumber } = require('libphonenumber-js');

// ==========================================
// 1. ENCRYPTION LAYER (AES-256-GCM)
// ==========================================
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || crypto.randomBytes(32).toString('hex');
if (!process.env.ENCRYPTION_KEY) {
    console.warn('⚠️ ENCRYPTION_KEY not set in .env! Using ephemeral key (data lost on restart).');
}

function encrypt(text) {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(ENCRYPTION_KEY, 'hex'), iv);
    const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return iv.toString('hex') + ':' + authTag.toString('hex') + ':' + encrypted.toString('hex');
}

function decrypt(data) {
    try {
        const [ivHex, authTagHex, encryptedHex] = data.split(':');
        const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(ENCRYPTION_KEY, 'hex'), Buffer.from(ivHex, 'hex'));
        decipher.setAuthTag(Buffer.from(authTagHex, 'hex'));
        return Buffer.concat([decipher.update(Buffer.from(encryptedHex, 'hex')), decipher.final()]).toString('utf8');
    } catch {
        return null;
    }
}

// ==========================================
// 2. DATABASE SETUP
// ==========================================
const db = new sqlite3.Database('./bot_database.db');
const dbRun = promisify(db.run).bind(db);
const dbGet = promisify(db.get).bind(db);

async function initDB() {
    await dbRun(`CREATE TABLE IF NOT EXISTS users (
        user_id INTEGER PRIMARY KEY,
        email_user TEXT,
        email_pass TEXT,
        smtp_host TEXT,
        smtp_port INTEGER DEFAULT 465,
        smtp_secure INTEGER DEFAULT 1,
        lang_code TEXT DEFAULT 'ID'
    )`);
    console.log('✅ Database initialized.');
}

// ==========================================
// 3. RATE LIMITER
// ==========================================
const rateLimitMap = new Map();
const RATE_LIMIT_MS = 60000;

function checkRateLimit(userId) {
    const now = Date.now();
    const lastSend = rateLimitMap.get(userId);
    if (lastSend && now - lastSend < RATE_LIMIT_MS) {
        return Math.ceil((RATE_LIMIT_MS - (now - lastSend)) / 1000);
    }
    rateLimitMap.set(userId, now);
    return 0;
}

// ==========================================
// 4. MULTI-TEMPLATE ENGINE
// ==========================================
const templates = {
    ID: {
        name: 'Indonesia 🇮🇩',
        subject: 'login tidak tersedia',
        body: (num) => `Halo Tim Dukungan WhatsApp,\n\nSaya ingin melaporkan masalah terkait nomor WhatsApp saya. Saat mencoba melakukan pendaftaran, setiap kali saya ingin masuk selalu muncul pesan "Login Tidak Tersedia Saat Ini".\n\nSaya sangat berharap pihak WhatsApp dapat membantu agar saya bisa menggunakan kembali nomor saya ${num} tanpa muncul kendala tersebut.\n\nTerima kasih atas perhatian dan bantuannya.`
    },
    EN: {
        name: 'English 🇺🇸',
        subject: 'Login unavailable at the moment',
        body: (num) => `Hello WhatsApp Support Team,\n\nI am reporting an issue with my account. Every time I try to register or log in, I receive the message "Login unavailable at the moment".\n\nI hope you can help me restore access to my number ${num} without this obstacle.\n\nThank you for your assistance.`
    },
    PT: {
        name: 'Portuguese 🇧🇷',
        subject: 'Login não disponível no momento',
        body: (num) => `Olá Equipe de Suporte do WhatsApp,\n\nEstou relatando um problema com meu número. Sempre que tento entrar, aparece a mensagem "Login não disponível no momento".\n\nEspero que possam me ajudar a voltar a usar meu número ${num} sem esse obstáculo.\n\nObrigado pela atenção e ajuda.`
    },
    ES: {
        name: 'Spanish 🇪🇸',
        subject: 'Inicio de sesión no disponible',
        body: (num) => `Hola Equipo de Soporte de WhatsApp,\n\nQuiero reportar un problema con mi número de WhatsApp. Al intentar registrarme, aparece el mensaje "Inicio de sesión no disponible en este momento".\n\nEspero que puedan ayudarme a recuperar mi número ${num} sin este inconveniente.\n\nGracias por su atención y ayuda.`
    }
};

const getMailHosts = (email) => {
    const domain = email.split('@')[1]?.toLowerCase();
    if (domain === 'gmail.com') return { smtp: 'smtp.gmail.com', port: 465, secure: 1 };
    if (domain === 'yahoo.com' || domain === 'ymail.com') return { smtp: 'smtp.mail.yahoo.com', port: 465, secure: 1 };
    if (domain === 'outlook.com' || domain === 'hotmail.com') return { smtp: 'smtp-mail.outlook.com', port: 587, secure: 0 };
    return null;
};

const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));

// ==========================================
// 5. TRANSPORTER CACHE (Connection Pooling)
// ==========================================
const transporterCache = new Map();

function getTransporter(user) {
    if (transporterCache.has(user.user_id)) return transporterCache.get(user.user_id);

    const password = decrypt(user.email_pass);
    if (!password) {
        throw new Error('Failed to decrypt stored password. Re-configure gateway.');
    }

    const transporter = nodemailer.createTransport({
        pool: true,
        host: user.smtp_host,
        port: user.smtp_port || 465,
        secure: !!(user.smtp_secure ?? 1),
        auth: { user: user.email_user, pass: password },
        maxConnections: 3,
        maxMessages: 10,
    });

    transporterCache.set(user.user_id, transporter);
    return transporter;
}

function clearTransporterCache(userId) {
    if (transporterCache.has(userId)) {
        transporterCache.get(userId).close();
        transporterCache.delete(userId);
    }
}

// ==========================================
// 6. UI ENGINE (ANTI-STACKING)
// ==========================================
const bot = new Telegraf(process.env.BOT_TOKEN);

const updateUI = async (ctx, text, keyboardLayout = []) => {
    const markup = keyboardLayout.length > 0 ? Markup.inlineKeyboard(keyboardLayout) : undefined;
    let msgId = ctx.session?.uiMsgId;

    if (ctx.callbackQuery?.message?.message_id) {
        msgId = ctx.callbackQuery.message.message_id;
        if (ctx.session) ctx.session.uiMsgId = msgId;
    }

    try {
        if (msgId) {
            await ctx.telegram.editMessageText(ctx.chat.id, msgId, null, text, { parse_mode: 'HTML', ...markup });
        } else {
            const msg = await ctx.reply(text, { parse_mode: 'HTML', ...markup });
            if (ctx.session) ctx.session.uiMsgId = msg.message_id;
        }
    } catch (error) {
        if (error.description && error.description.includes('message is not modified')) return;
        try {
            const msg = await ctx.reply(text, { parse_mode: 'HTML', ...markup });
            if (ctx.session) ctx.session.uiMsgId = msg.message_id;
        } catch (retryErr) {
            console.error('UI update failed:', retryErr.message);
        }
    }
};

const showDashboard = async (ctx) => {
    let userData;
    try {
        userData = await dbGet('SELECT * FROM users WHERE user_id = ?', [ctx.from.id]);
    } catch (e) {
        console.error('DB error in showDashboard:', e.message);
        return ctx.reply('⚠️ Database error. Try again later.');
    }
    const lang = userData?.lang_code || 'ID';

    const text = `<b>⌬ FIX MERAH | COMMAND CENTER ⌬</b>\n` +
                 `━━━━━━━━━━━━━━━━━━━━━━\n` +
                 `<b>[ NODE STATUS ]</b>\n` +
                 `⊛ Security : 🟢 <i>Encrypted (AES-256-GCM)</i>\n` +
                 `⊛ Account  : <code>${userData?.email_user || 'UNCONFIGURED'}</code>\n` +
                 `⊛ Template : <b>${templates[lang].name}</b>\n` +
                 `━━━━━━━━━━━━━━━━━━━━━━\n` +
                 `<i>Awaiting transmission request...</i>`;

    const keyboard = [
        [Markup.button.callback('⚡ EXECUTE FIX NOMOR', 'MENU_KIRIM')],
        [
            Markup.button.callback('⚙️ Gateway', 'MENU_SETUP'),
            Markup.button.callback('🌐 Template', 'MENU_LANG')
        ],
        [
            Markup.button.callback('🗑️ Purge', 'MENU_RESET'),
            Markup.button.callback('💎 License', 'MENU_PREMIUM')
        ]
    ];

    await updateUI(ctx, text, keyboard);
};

// ==========================================
// 7. SCENES (WIZARDS)
// ==========================================

const setupWizard = new Scenes.WizardScene(
    'SETUP_WIZARD',
    async (ctx) => {
        if (ctx.callbackQuery) return;
        await updateUI(ctx, `<b>[ INITIALIZE GATEWAY ]</b>\n━━━━━━━━━━━━━━━━━━━━━━\n> Enter your <b>Email Address</b>:\n\n<i>*Auto-delete active</i>`, [[Markup.button.callback('✖️ Cancel Operation', 'CANCEL')]]);
        return ctx.wizard.next();
    },
    async (ctx) => {
        if (ctx.callbackQuery) return;
        if (!ctx.message?.text) {
            await ctx.reply('⚠️ Please send text only.');
            return;
        }
        await ctx.deleteMessage().catch(() => {});
        ctx.scene.state.email = ctx.message.text.trim();
        await updateUI(ctx, `<b>[ AUTHENTICATION ]</b>\n━━━━━━━━━━━━━━━━━━━━━━\nTarget: <code>${ctx.scene.state.email}</code>\n\n> Enter <b>App Password</b>:`, [[Markup.button.callback('✖️ Cancel Operation', 'CANCEL')]]);
        return ctx.wizard.next();
    },
    async (ctx) => {
        if (ctx.callbackQuery) return;
        if (!ctx.message?.text) {
            await ctx.reply('⚠️ Please send text only.');
            return;
        }
        await ctx.deleteMessage().catch(() => {});
        ctx.scene.state.pass = ctx.message.text.trim();
        const hosts = getMailHosts(ctx.scene.state.email);

        if (hosts) {
            try {
                clearTransporterCache(ctx.from.id);
                await dbRun(
                    `INSERT INTO users (user_id, email_user, email_pass, smtp_host, smtp_port, smtp_secure)
                     VALUES (?, ?, ?, ?, ?, ?)
                     ON CONFLICT(user_id) DO UPDATE SET
                     email_user=excluded.email_user, email_pass=excluded.email_pass,
                     smtp_host=excluded.smtp_host, smtp_port=excluded.smtp_port, smtp_secure=excluded.smtp_secure`,
                    [ctx.from.id, ctx.scene.state.email, encrypt(ctx.scene.state.pass), hosts.smtp, hosts.port, hosts.secure]
                );
            } catch (e) {
                console.error('DB error in setupWizard:', e.message);
                await updateUI(ctx, `❌ <b>[ DB ERROR ]</b> Failed to save configuration.`);
                await delay(2000);
                await ctx.scene.leave();
                return showDashboard(ctx);
            }
            await updateUI(ctx, `✅ <b>[ SUCCESS ]</b> Node Secured & Encrypted.`);
            await delay(2000);
            await ctx.scene.leave();
            return showDashboard(ctx);
        } else {
            await updateUI(ctx, `🌐 <b>[ CUSTOM SMTP ]</b>\n> Enter <b>SMTP Host</b> (e.g. smtp.hostinger.com):\n> Optional: include port as <code>host:port</code>`, [[Markup.button.callback('✖️ Cancel', 'CANCEL')]]);
            return ctx.wizard.next();
        }
    },
    async (ctx) => {
        if (ctx.callbackQuery) return;
        if (!ctx.message?.text) {
            await ctx.reply('⚠️ Please send text only.');
            return;
        }
        await ctx.deleteMessage().catch(() => {});

        const input = ctx.message.text.trim();
        const [host, portStr] = input.split(':');
        const port = portStr ? parseInt(portStr) : 465;
        const secure = port === 465 ? 1 : 0;

        try {
            clearTransporterCache(ctx.from.id);
            await dbRun(
                `INSERT INTO users (user_id, email_user, email_pass, smtp_host, smtp_port, smtp_secure)
                 VALUES (?, ?, ?, ?, ?, ?)
                 ON CONFLICT(user_id) DO UPDATE SET
                 email_user=excluded.email_user, email_pass=excluded.email_pass,
                 smtp_host=excluded.smtp_host, smtp_port=excluded.smtp_port, smtp_secure=excluded.smtp_secure`,
                [ctx.from.id, ctx.scene.state.email, encrypt(ctx.scene.state.pass), host, port, secure]
            );
        } catch (e) {
            console.error('DB error in setupWizard custom:', e.message);
            await updateUI(ctx, `❌ <b>[ DB ERROR ]</b> Failed to save configuration.`);
            await delay(2000);
            await ctx.scene.leave();
            return showDashboard(ctx);
        }

        await updateUI(ctx, `✅ <b>[ SUCCESS ]</b> Custom node secured & encrypted.`);
        await delay(2000);
        await ctx.scene.leave();
        return showDashboard(ctx);
    }
);

const kirimWizard = new Scenes.WizardScene(
    'KIRIM_WIZARD',
    async (ctx) => {
        if (ctx.callbackQuery) return;
        let user;
        try {
            user = await dbGet('SELECT * FROM users WHERE user_id = ?', [ctx.from.id]);
        } catch (e) {
            console.error('DB error in kirimWizard:', e.message);
            await ctx.answerCbQuery?.('⚠️ Database error.', { show_alert: true });
            await ctx.scene.leave();
            return showDashboard(ctx);
        }

        if (!user?.email_user) {
            await ctx.answerCbQuery?.('⚠️ Configure Gateway First.', { show_alert: true });
            await ctx.scene.leave();
            return showDashboard(ctx);
        }

        await updateUI(ctx, `<b>[ TRANSMISSION SETUP ]</b>\n━━━━━━━━━━━━━━━━━━━━━━\n> Enter target <b>WhatsApp Number</b>:\n<i>Format: +628...</i>`, [[Markup.button.callback('✖️ Abort Execution', 'CANCEL')]]);
        return ctx.wizard.next();
    },
    async (ctx) => {
        if (ctx.callbackQuery) return;
        if (!ctx.message?.text) {
            await ctx.reply('⚠️ Please send text only.');
            return;
        }
        await ctx.deleteMessage().catch(() => {});

        const nomor = ctx.message.text.trim();

        let formattedNumber;
        try {
            const phone = parsePhoneNumber(nomor);
            if (!phone?.isValid()) {
                const err = await ctx.reply('⚠️ Invalid phone number! Use format: +628...');
                await delay(1500);
                await ctx.deleteMessage(err.message_id).catch(() => {});
                return;
            }
            formattedNumber = phone.formatInternational();
        } catch {
            const err = await ctx.reply('⚠️ Invalid format! Use format: +628...');
            await delay(1500);
            await ctx.deleteMessage(err.message_id).catch(() => {});
            return;
        }

        const cooldownRemaining = checkRateLimit(ctx.from.id);
        if (cooldownRemaining > 0) {
            await updateUI(ctx, `⏳ <b>[ RATE LIMITED ]</b>\nPlease wait <b>${cooldownRemaining}s</b> before next transmission.`);
            await delay(3000);
            await ctx.scene.leave();
            return showDashboard(ctx);
        }

        let user, template;
        try {
            user = await dbGet('SELECT * FROM users WHERE user_id = ?', [ctx.from.id]);
            template = templates[user.lang_code || 'ID'];
        } catch (e) {
            console.error('DB error in kirimWizard send:', e.message);
            await updateUI(ctx, `❌ <b>[ DB ERROR ]</b>\n<code>${e.message}</code>`);
            await delay(3000);
            await ctx.scene.leave();
            return showDashboard(ctx);
        }

        await updateUI(ctx, `⏳ <i>[ EXECUTING ] Routing payload via SMTP...</i>`);

        let transporter;
        try {
            transporter = getTransporter(user);
            await transporter.verify();
        } catch (e) {
            await updateUI(ctx, `❌ <b>[ SMTP ERROR ]</b>\nConnection failed: <code>${e.message}</code>`);
            await delay(3000);
            await ctx.scene.leave();
            return showDashboard(ctx);
        }

        try {
            await transporter.sendMail({
                from: user.email_user,
                to: 'support@support.whatsapp.com',
                subject: template.subject,
                text: template.body(formattedNumber)
            });
            await delay(3000);
            await updateUI(ctx, `✅ <b>[ TRANSMISSION COMPLETE ]</b>\nPayload delivered for <code>${formattedNumber}</code>.`);
        } catch (e) {
            await updateUI(ctx, `❌ <b>[ TRANSMISSION FAILED ]</b>\n<code>${e.message}</code>`);
        }

        await delay(3000);
        await ctx.scene.leave();
        return showDashboard(ctx);
    }
);

// ==========================================
// 8. ROUTING & HANDLERS
// ==========================================

bot.use(session());
bot.use((ctx, next) => {
    if (!ctx.session) ctx.session = {};
    return next();
});

const stage = new Scenes.Stage([setupWizard, kirimWizard]);

stage.action('CANCEL', async (ctx) => {
    await ctx.answerCbQuery('Operation Aborted.');
    await ctx.scene.leave();
    return showDashboard(ctx);
});

bot.use(stage.middleware());

bot.start(async (ctx) => {
    try {
        await dbGet('SELECT 1 FROM users LIMIT 1');
    } catch {
        await ctx.reply('⚠️ Database not ready. Please wait a moment and try again.');
        return;
    }
    return showDashboard(ctx);
});
bot.command('menu', showDashboard);

bot.action('MENU_SETUP', (ctx) => { ctx.answerCbQuery(); ctx.scene.enter('SETUP_WIZARD'); });
bot.action('MENU_KIRIM', (ctx) => { ctx.answerCbQuery(); ctx.scene.enter('KIRIM_WIZARD'); });

bot.action('MENU_LANG', async (ctx) => {
    ctx.answerCbQuery();
    const buttons = Object.keys(templates).map(code =>
        [Markup.button.callback(templates[code].name, `SET_LANG_${code}`)]
    );
    buttons.push([Markup.button.callback('⬅️ Back to Control', 'CANCEL')]);
    await updateUI(ctx, `<b>[ TEMPLATE CONFIG ]</b>\n━━━━━━━━━━━━━━━━━━━━━━\nSelect regional node language:`, buttons);
});

bot.action(/^SET_LANG_(.+)$/, async (ctx) => {
    const lang = ctx.match[1];
    try {
        await dbRun('UPDATE users SET lang_code = ? WHERE user_id = ?', [lang, ctx.from.id]);
    } catch (e) {
        console.error('DB error SET_LANG:', e.message);
        return ctx.answerCbQuery('⚠️ Database error.', { show_alert: true });
    }
    ctx.answerCbQuery(`Template set to ${lang}`);
    return showDashboard(ctx);
});

bot.action('MENU_RESET', async (ctx) => {
    try {
        clearTransporterCache(ctx.from.id);
        await dbRun('DELETE FROM users WHERE user_id = ?', [ctx.from.id]);
    } catch (e) {
        console.error('DB error MENU_RESET:', e.message);
        return ctx.answerCbQuery('⚠️ Database error.', { show_alert: true });
    }
    ctx.answerCbQuery('System Purged.', { show_alert: true });
    return showDashboard(ctx);
});

bot.action('MENU_PREMIUM', (ctx) => ctx.answerCbQuery('FIX MERAH PREMIUM ACTIVE', { show_alert: true }));

bot.on('message', async (ctx, next) => {
    if (!ctx.scene.current) await ctx.deleteMessage().catch(() => {});
    return next();
});

// ==========================================
// 9. GRACEFUL STARTUP & SHUTDOWN
// ==========================================
async function main() {
    await initDB();

    bot.launch().then(() => {
        console.log('🤖 [FIX MERAH] Session Engine Online.');
        console.log(`🔐 Encryption: ${process.env.ENCRYPTION_KEY ? 'Persistent key' : 'Ephemeral key (WARNING)'}`);
    }).catch(err => {
        console.error('Failed to launch bot:', err);
        process.exit(1);
    });

    process.once('SIGINT', () => {
        bot.stop('SIGINT');
        transporterCache.forEach(t => t.close());
        db.close();
    });
    process.once('SIGTERM', () => {
        bot.stop('SIGTERM');
        transporterCache.forEach(t => t.close());
        db.close();
    });
}

main().catch(err => {
    console.error('Fatal startup error:', err);
    process.exit(1);
});
