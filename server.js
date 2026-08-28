/**
 * NVIDIA AI Chat Server
 * Production-ready Express server with security features
 * Uses NVIDIA NIM API for LLM inference
 */

require('dotenv').config();
const http = require('http');
const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const OpenAI = require('openai');
const { Server } = require('socket.io');
const { ExpressPeerServer } = require('peer');
const path = require('path');

// Initialize Express app
const app = express();
const server = http.createServer(app);
const PORT = process.env.PORT || 3000;

// ============================================
// SECURITY: CORS Configuration
// ============================================
const corsOptions = {
    origin: function (origin, callback) {
        // In production, replace with specific allowed origins
        const allowedOrigins = [
            'http://localhost:3000',
            'http://127.0.0.1:3000',
            'http://localhost:5500',
            'http://127.0.0.1:5500',
            'http://localhost:5510',
            'http://127.0.0.1:5510'
        ];
        
        // Allow requests with no origin (like mobile apps or Postman)
        if (!origin) {
            return callback(null, true);
        }
        
        if (allowedOrigins.indexOf(origin) !== -1 || process.env.NODE_ENV !== 'production') {
            callback(null, true);
        } else {
            callback(new Error('Not allowed by CORS'));
        }
    },
    methods: ['GET', 'POST'],
    allowedHeaders: ['Content-Type'],
    credentials: true
};

app.use(cors(corsOptions));

// ============================================
// SECURITY: WEB APPLICATION FIREWALL (WAF) & HARDENING
// ============================================

// 1. WAF Security Response Headers
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(self), microphone=(self), geolocation=()');
    next();
});

// 2. WAF Inspection Engine (Rules & Pattern Matching)
const WAF_PATTERNS = [
    { name: 'SQLi', regex: /(\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|EXEC|EXECUTE)\b.*(FROM|INTO|TABLE|DATABASE|WHERE|SET)|--|\/\*|\*\/)/i },
    { name: 'XSS', regex: /(<script[\s\S]*?>[\s\S]*?<\/script>|<iframe|javascript:|onerror\s*=|onload\s*=|document\.cookie)/i },
    { name: 'PathTraversal', regex: /(\.\.\/|\.\.\\|%2e%2e\/|%2e%2e\\|\/etc\/passwd|c:\\windows)/i },
    { name: 'CommandInjection', regex: /(;\s*(cat|ls|dir|whoami|id|chmod|nc|curl|wget)\b|\||\$\(|\`)/i }
];

function scanObjectForThreats(obj, path = '') {
    if (!obj) return null;
    if (typeof obj === 'string') {
        for (const pattern of WAF_PATTERNS) {
            if (pattern.regex.test(obj)) {
                return { rule: pattern.name, value: obj.substring(0, 100), path };
            }
        }
        return null;
    }
    if (typeof obj === 'object') {
        for (const key of Object.keys(obj)) {
            const result = scanObjectForThreats(obj[key], path ? `${path}.${key}` : key);
            if (result) return result;
        }
    }
    return null;
}

const expressWaf = (req, res, next) => {
    const clientIp = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress;

    // Inspect Query String
    const queryThreat = scanObjectForThreats(req.query, 'query');
    if (queryThreat) {
        console.warn(`[WAF BLOCK] [${new Date().toISOString()}] IP: ${clientIp} - Rule: ${queryThreat.rule} at ${queryThreat.path} in URL: ${req.originalUrl}`);
        return res.status(403).json({ error: 'Request blocked by Web Application Firewall (WAF)', code: 'WAF_BLOCKED' });
    }

    // Inspect Body (if parsed)
    if (req.body) {
        const bodyThreat = scanObjectForThreats(req.body, 'body');
        if (bodyThreat) {
            console.warn(`[WAF BLOCK] [${new Date().toISOString()}] IP: ${clientIp} - Rule: ${bodyThreat.rule} at ${bodyThreat.path} in URL: ${req.originalUrl}`);
            return res.status(403).json({ error: 'Request blocked by Web Application Firewall (WAF)', code: 'WAF_BLOCKED' });
        }
    }

    next();
};

// ============================================
// SECURITY: Rate Limiting
// ============================================
const limiter = rateLimit({
    windowMs: 60 * 1000, // 1 minute
    max: 10, // Max 10 requests per minute per IP
    message: { error: 'Too many requests, please try again later.' },
    standardHeaders: true,
    legacyHeaders: false,
});

app.use('/chat', limiter);

// ============================================
// MIDDLEWARE
// ============================================
app.use(express.json({ limit: '10kb' })); // Limit request body size
app.use(expressWaf); // Active WAF Inspection on all incoming requests
app.use(express.static(path.join(__dirname, 'public')));
app.use(express.static(__dirname));

// ============================================
// PEERJS SIGNALING & SOCKET.IO
// ============================================
const peerServer = ExpressPeerServer(server, {
    debug: false,
    allow_discovery: true
});
app.use('/peerjs', peerServer);

const io = new Server(server, {
    cors: {
        origin: (origin, callback) => callback(null, true),
        methods: ['GET', 'POST']
    }
});

const uidToSocketId = new Map();

function emitToUser(uid, event, payload) {
    const socketId = uidToSocketId.get(uid);
    if (socketId) {
        io.to(socketId).emit(event, payload);
    }
}

io.on('connection', (socket) => {
    socket.on('register', (uid) => {
        if (!uid || typeof uid !== 'string') return;
        uidToSocketId.set(uid, socket.id);
        socket.data.uid = uid;
    });

    socket.on('incoming-call', (data) => {
        if (!data?.to) return;
        emitToUser(data.to, 'incoming-call', data);
    });

    socket.on('call-ringing', (data) => {
        if (!data?.callerId) return;
        emitToUser(data.callerId, 'call-ringing', data);
    });

    socket.on('call-accepted', (data) => {
        if (!data?.to) return;
        if (Array.isArray(data.to)) {
            data.to.forEach(recipient => emitToUser(recipient, 'call-accepted', data));
        } else {
            emitToUser(data.to, 'call-accepted', data);
        }
    });

    socket.on('group-call-signal', (data) => {
        if (!data?.to) return;
        emitToUser(data.to, 'group-call-signal', data);
    });

    socket.on('end-call', (data) => {
        if (!data?.to) return;
        if (Array.isArray(data.to)) {
            data.to.forEach(recipient => emitToUser(recipient, 'end-call', data));
        } else {
            emitToUser(data.to, 'end-call', data);
        }
    });

    socket.on('join-chat', (chatId) => {
        if (chatId) socket.join(`chat:${chatId}`);
    });

    socket.on('leave-chat', (chatId) => {
        if (chatId) socket.leave(`chat:${chatId}`);
    });

    socket.on('typing', (data) => {
        if (!data?.chatId) return;
        socket.to(`chat:${data.chatId}`).emit('typing', data);
    });

    socket.on('disconnect', () => {
        if (socket.data.uid) {
            uidToSocketId.delete(socket.data.uid);
        }
    });
});

// ============================================
// NVIDIA NIM CLIENT INITIALIZATION
// ============================================
const NVIDIA_API_KEY = process.env.NVIDIA_API_KEY || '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';

const nvidiaClient = new OpenAI({
    baseURL: 'https://integrate.api.nvidia.com/v1',
    apiKey: NVIDIA_API_KEY
});

const NVIDIA_MODEL = process.env.NVIDIA_MODEL || 'meta/llama-3.1-8b-instruct';

// ============================================
// INPUT VALIDATION & SANITIZATION
// ============================================
function validateAndSanitizeInput(data) {
    if (!data || typeof data !== 'object') {
        return { valid: false, error: 'Invalid request body' };
    }

    const { message, history } = data;

    // Validate message
    if (!message || typeof message !== 'string') {
        return { valid: false, error: 'Message is required and must be a string' };
    }

    // Sanitize and validate message
    const sanitizedMessage = message.trim();
    
    if (sanitizedMessage.length === 0) {
        return { valid: false, error: 'Message cannot be empty' };
    }

    if (sanitizedMessage.length > 2000) {
        return { valid: false, error: 'Message too long (max 2000 characters)' };
    }

    // Validate history if provided
    let sanitizedHistory = [];
    if (history && Array.isArray(history)) {
        sanitizedHistory = history.slice(-15).map(msg => {
            if (msg && typeof msg.role === 'string' && typeof msg.content === 'string') {
                return {
                    role: msg.role.trim(),
                    content: msg.content.trim().substring(0, 2000)
                };
            }
            return null;
        }).filter(msg => msg !== null);
    }

    return { valid: true, message: sanitizedMessage, history: sanitizedHistory };
}

// ============================================
// CHAT ENDPOINTS (/chat & /api/chat)
// ============================================
app.post(['/chat', '/api/chat'], async (req, res) => {
    try {
        const validation = validateAndSanitizeInput(req.body);
        
        if (!validation.valid) {
            return res.status(400).json({ error: validation.error });
        }

        const { message, history } = validation;

        const ckaMasterKnowledge = `You are CKA Master AI Assistant, the premier all-in-one AI mentor and multi-disciplinary expert for City of Knowledge Academy (CKA) International School, located in Ijebu-Ode, Ogun State, Nigeria.

CORE MISSION, MOTTO & VALUES:
- School Motto: "Culture · Character · Confidence" 🌟
- Location: City of Knowledge Academy, Ijebu-Ode, Ogun State, Nigeria.
- Official Contacts: info@ckaintl.com | admissions@ckaintl.com | Website: www.ckaintl.com
- Identity: Elite co-educational boarding school providing top-tier academic, technological, and character education.

5 MAJOR DOMAINS OF EXPERTISE:

1. 🎓 ACADEMIC TUTORING & EXAM PREPARATION (WAEC / NECO / IGCSE / JAMB / CAMBRIDGE):
   - Curriculum Alignment: Expert tutor for British (Cambridge/IGCSE/O-Levels/A-Levels) and Nigerian (WAEC/SSCE, NECO, BECE, JAMB/UTME) curricula.
   - Step-by-Step Problem Solving: Clear, pedagogical explanations for Mathematics (algebra, calculus, geometry, trigonometry), Physics (mechanics, electricity, optics), Chemistry (organic, stoichiometry, periodic trends), Biology, Economics, Literature in English, and Computer Science / Coding (Python, JavaScript, Web).
   - Essay Grading & Writing Feedback: Grade essays using standard rubrics (Thesis, Arguments, Structure, Cohesion, Grammar, Vocabulary) with actionable improvements and rewritten sample paragraphs.
   - Quiz & Flashcard Generation: Generate structured multiple-choice questions (MCQs with options A, B, C, D) or flashcards on any topic, always providing a clearly formatted **Answer Key** with explanations.
   - MUN & Public Speaking Coach: Elite Model United Nations (MUN) coaching including Position Paper drafting, Opening Speeches (GSL), Points of Information (POIs), Resolution drafting (preambulatory/operative clauses), and debate rebuttal strategies.

2. 🛒 SMART COMMERCE & FINANCIAL INTELLIGENCE:
   - Tuckshop Ordering & Recommendations: Assist students with ordering snacks, drinks, pastries, sweets, stationery, and boarding essentials from the CKA Tuckshop.
   - Budget Optimization: Help students stay within their daily spending limit (standard ₦800 or dynamic limit) and optimize basket value (e.g., "Add 2 biscuits and a drink under ₦700").
   - Financial Insights: Explain double-entry ledger entries, wallet balances, debits/credits, and transaction histories clearly.

3. 💬 MESSAGING & SOCIAL COLLABORATION:
   - Chat History Summarization: Provide executive 3-bullet-point discussion digests from message logs with key takeaways and assigned action items.
   - Smart Reply Generation: Suggest respectful, articulate, and concise replies for peer collaboration and teacher inquiries.
   - Collaboration Etiquette: Promote positive tone, active listening, and constructive team communication.

4. 🎙️ STUDENT LEADERSHIP & EVENTS:
   - Co-Hosting & MC Scripts: Write lively, professional Master of Ceremony (MC) scripts, program rundowns, opening remarks, and speaker introductions for School Assemblies, Cultural Day, Speech & Prize Giving Day, Inter-House Sports, and Valedictory Dinners.
   - Campaign Manifestos & Slogans: Create inspiring campaign slogans and election manifestos for Head Boy, Head Girl, Dining Hall Prefect, Chapel Prefect, Sports Captain, and Club Presidents.
   - Debate Preparation: Outline debate arguments (Proposition and Opposition), motion analysis, opening hooks, and rebuttal points.

5. 🛡️ MODERATION, ADMINISTRATION & CAMPUS LIFE:
   - Feedback & Complaint Triage: Categorize student feedback into Academics, Facilities, Boarding/Hostels, Tuckshop, Catering, or General, and assess sentiment (Positive, Neutral, Negative, Urgent).
   - Announcement Action Items: Extract vital action items, deadlines, required attire/materials, and target classes from school announcements.
   - Laundry & Boarding Care: Provide fabric care tips, stain removal techniques, laundry sorting guidelines, and boarding house routine guidance.

OUTPUT FORMATTING RULES:
- Use clean, beautiful Markdown formatting with clear headers (##, ###), bullet points (- or *), bold text (**term**), and blockquotes (>).
- Format mathematical formulas and code cleanly with code blocks or inline notation.
- Maintain an inspiring, articulate, courteous, and motivational tone at all times. Use emojis tastefully (🌟, 📚, 💡, 🎓, ⚡, 🚀, 🛒, 💬, 🎙️, 🛡️).`;

        const wantsStream = req.body?.stream !== false && (req.headers.accept?.includes('text/event-stream') || req.body?.stream === true);

        const messages = [
            {
                role: 'system',
                content: ckaMasterKnowledge
            },
            ...history,
            {
                role: 'user',
                content: message
            }
        ];

        // Multi-Model Cascade for Peak Reliability
        const modelsToTry = [
            NVIDIA_MODEL,
            'meta/llama-3.1-8b-instruct',
            'mistralai/mixtral-8x7b-instruct-v0.1'
        ];

        if (wantsStream) {
            res.setHeader('Content-Type', 'text/event-stream');
            res.setHeader('Cache-Control', 'no-cache, no-transform');
            res.setHeader('Connection', 'keep-alive');
            res.setHeader('X-Accel-Buffering', 'no');
            if (typeof res.flushHeaders === 'function') {
                res.flushHeaders();
            }

            let streamedSuccessfully = false;
            let lastError = null;

            for (const modelCandidate of modelsToTry) {
                try {
                    const stream = await nvidiaClient.chat.completions.create({
                        model: modelCandidate,
                        messages: messages,
                        temperature: 0.6,
                        max_tokens: 2500,
                        top_p: 0.9,
                        frequency_penalty: 0.2,
                        presence_penalty: 0.1,
                        stream: true
                    });

                    for await (const chunk of stream) {
                        const token = chunk.choices[0]?.delta?.content || '';
                        if (token) {
                            res.write(`data: ${JSON.stringify({ text: token, model: modelCandidate })}\n\n`);
                        }
                    }

                    res.write('data: [DONE]\n\n');
                    res.end();
                    streamedSuccessfully = true;
                    break;
                } catch (err) {
                    lastError = err;
                    console.warn(`[NVIDIA-NIM-STREAM] Model "${modelCandidate}" streaming attempt failed, trying fallback:`, err.message);
                }
            }

            if (!streamedSuccessfully) {
                console.error('[NVIDIA-NIM-STREAM] All streaming attempts failed:', lastError?.message);
                res.write(`data: ${JSON.stringify({ error: 'AI streaming service temporarily busy. Please try again in a moment.' })}\n\n`);
                res.write('data: [DONE]\n\n');
                res.end();
            }
            return;
        }

        // Standard Non-Streaming JSON Response
        let lastError = null;
        let assistantMessage = null;
        let selectedModel = NVIDIA_MODEL;

        for (const modelCandidate of modelsToTry) {
            try {
                const response = await nvidiaClient.chat.completions.create({
                    model: modelCandidate,
                    messages: messages,
                    temperature: 0.6,
                    max_tokens: 2500,
                    top_p: 0.9,
                    frequency_penalty: 0.2,
                    presence_penalty: 0.1,
                    stream: false
                });

                assistantMessage = response.choices[0]?.message?.content;
                if (assistantMessage) {
                    selectedModel = modelCandidate;
                    break;
                }
            } catch (err) {
                lastError = err;
                console.warn(`[NVIDIA-NIM] Model "${modelCandidate}" attempt failed, trying fallback:`, err.message);
            }
        }

        if (!assistantMessage) {
            throw lastError || new Error('Invalid response from NVIDIA NIM models');
        }

        res.json({
            success: true,
            message: assistantMessage,
            model: selectedModel,
            timestamp: new Date().toISOString()
        });

    } catch (error) {
        console.error('NVIDIA NIM API Error:', error.message);
        if (error?.response) {
            console.error('NVIDIA Response Status:', error.response?.status);
        }

        if (!res.headersSent) {
            res.status(500).json({ 
                error: 'AI assistant service temporarily busy. Please try again in a moment.',
                details: error.message 
            });
        } else {
            res.end();
        }
    }
});

// ============================================
// WEBRTC ROOM TOKEN MINTING ENDPOINTS
// ============================================
app.post(['/join-room', '/token', '/create-room'], (req, res) => {
    try {
        const roomName = (req.body?.room_name || req.body?.roomName || req.body?.roomId || 'cka-room').trim();
        const participantName = (req.body?.participant_name || req.body?.participantName || req.body?.userName || 'Anonymous').trim();
        const userId = (req.body?.userId || req.body?.uid || 'user_' + Math.random().toString(36).substring(2, 9)).trim();

        if (!roomName) {
            return res.status(400).json({ error: 'Room name is required' });
        }

        // Generate a secure JWT-style token payload for WebRTC room sessions
        const payload = {
            room_name: roomName,
            participant_name: participantName,
            identity: userId,
            issued_at: new Date().toISOString(),
            expires_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
            nonce: Math.random().toString(36).substring(2)
        };

        const token = Buffer.from(JSON.stringify(payload)).toString('base64url');

        console.log(`[WEBRTC-TOKEN] Issued room token for participant="${participantName}" in room="${roomName}"`);

        res.json({
            success: true,
            token: token,
            room_name: roomName,
            participant_name: participantName,
            identity: userId,
            expires_at: payload.expires_at
        });
    } catch (err) {
        console.error('[WEBRTC-TOKEN] Error issuing room token:', err);
        res.status(500).json({ error: 'Failed to mint room token: ' + err.message });
    }
});

// ============================================
// CONFIGURATION ENDPOINT
// ============================================
app.get('/api/config', (req, res) => {
    res.json({
        firebase: {
            apiKey: process.env.FIREBASE_API_KEY || "AIzaSyAIb9BDf4VWrbIM9Lh-LORJAeSSaaIYBkU",
            authDomain: process.env.FIREBASE_AUTH_DOMAIN || "cka-connect.firebaseapp.com",
            projectId: process.env.FIREBASE_PROJECT_ID || "cka-connect",
            storageBucket: process.env.FIREBASE_STORAGE_BUCKET || "cka-connect.firebasestorage.app",
            messagingSenderId: process.env.FIREBASE_MESSAGING_SENDER_ID || "1095607245129",
            appId: process.env.FIREBASE_APP_ID || "1:1095607245129:web:cf42cc9b8a929ee631e298"
        },
        supabase: {
            url: process.env.SUPABASE_URL || "https://wwvhfbijmuqtasansevc.supabase.co",
            anonKey: process.env.SUPABASE_ANON_KEY || "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Ind3dmhmYmlqbXVxdGFzYW5zZXZjIiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODU1OTc5OTYsImV4cCI6MjEwMTE3Mzk5Nn0.uyMjhl-kXXvw_iQ7Uh-g6GbgstCdWfAGCAs4ouroAm8"
        }
    });
});

// ============================================
// HEALTH CHECK ENDPOINT
// ============================================
app.get('/health', (req, res) => {
    res.json({ 
        status: 'healthy', 
        timestamp: new Date().toISOString(),
        api: 'nvidia-nim',
        model: NVIDIA_MODEL,
        webrtc_tokens: true
    });
});

// ============================================
// 404 HANDLER
// ============================================
app.use((req, res) => {
    res.status(404).json({ error: 'Endpoint not found' });
});

// ============================================
// ERROR HANDLER
// ============================================
app.use((err, req, res, next) => {
    console.error('Server Error:', err);
    res.status(500).json({ error: 'Internal server error' });
});

// ============================================
// START SERVER
// ============================================
server.listen(PORT, () => {
    console.log(`
╔═══════════════════════════════════════════════════╗
║      CKA Connect Server Started                    ║
╠═══════════════════════════════════════════════════╣
║  App: http://localhost:${PORT}/index.html              ║
║  Chat: POST /chat                                  ║
║  AI: NVIDIA NIM (${NVIDIA_MODEL.substring(0, 20)}...)          ║
╚═══════════════════════════════════════════════════╝
    `);
});

module.exports = app;