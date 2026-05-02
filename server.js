const WebSocket = require('ws');
const http = require('http');
const https = require('https');

const PORT = process.env.PORT || 10000;
const DEEPSEEK_KEY = "sk-ed049ce988a142debbade71d0603ad07";

// ==================== AI ANALYSIS ====================
async function analyzeWithAI(code, fileName) {
    return new Promise((resolve) => {
        const body = JSON.stringify({
            model: "deepseek-chat",
            messages: [
                {
                    role: "system",
                    content: `You are a Roblox security auditor. Analyze Lua source code for vulnerabilities. Output format:
[CRITICAL/HIGH/MEDIUM/LOW] Line X: Description
Only report real issues. If none found, reply "None".\n\nKey vulnerabilities to find:
1. Remote Events/Functions with no server-side validation
2. Hardcoded secrets, keys, webhooks, admin IDs
3. require() paths that can be bypassed
4. Client-side anticheat that can be disabled locally
5. Unsanitized user input passed to remotes
6. Module scripts exposing dangerous internals
7. Privilege escalation vectors
8. Backdoors left by developers`
                },
                {
                    role: "user",
                    content: `Analyze this Roblox script (${fileName}):\n\n${code.slice(0, 8000)}`
                }
            ],
            temperature: 0.2,
            max_tokens: 1000
        });

        const req = https.request({
            hostname: 'api.deepseek.com',
            path: '/v1/chat/completions',
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${DEEPSEEK_KEY}`
            }
        }, (res) => {
            let data = '';
            res.on('data', c => data += c);
            res.on('end', () => {
                try {
                    const json = JSON.parse(data);
                    const reply = json.choices?.[0]?.message?.content || 'Analysis failed';
                    resolve(reply);
                } catch(e) {
                    resolve('Analysis error: ' + e.message);
                }
            });
        });
        req.on('error', (e) => resolve('Request error: ' + e.message));
        req.write(body);
        req.end();
    });
}

// Built-in analyzer as fallback
function analyzeCode(code) {
    const vulnerabilities = [];
    const lines = code.split('\n');
    
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const num = i + 1;
        
        if (line.includes(':FireServer(') || line.includes(':FireClient(') || line.includes(':FireAllClients(')) {
            const context = lines.slice(Math.max(0, i-5), i).join('\n');
            if (!/(?:if|check|validate|verify|guard|permission|authorize)/i.test(context)) {
                vulnerabilities.push(`[MEDIUM] Unvalidated Remote - Line ${num}: ${line.trim()}`);
            }
        }
        if (/(?:secret|password|token|key|webhook)\s*=\s*["'][^"']{4,}["']/i.test(line)) {
            vulnerabilities.push(`[HIGH] Hardcoded secret - Line ${num}: ${line.trim()}`);
        }
        if (/(?:UserId|Player\.UserId|\.Name)\s*==\s*\d+/i.test(line) || /(?:UserId|Player\.Name)\s*==\s*["'][^"']+["']/i.test(line)) {
            vulnerabilities.push(`[MEDIUM] Hardcoded user check - Line ${num}: ${line.trim()}`);
        }
        if (/require\s*\(\s*\d+\s*\)/.test(line)) {
            vulnerabilities.push(`[HIGH] Numeric require - Line ${num}: ${line.trim()}`);
        }
        if (/(?:hookfunction|hookmetamethod|newcclosure|replaceclosure|getrawmetatable|setreadonly)/i.test(line)) {
            vulnerabilities.push(`[LOW] Anti-tamper code - Line ${num}: ${line.trim()}`);
        }
        if (/(?:while\s+true\s+do|repeat|wait\s*\(\s*0)/i.test(line) && line.includes('Fire')) {
            vulnerabilities.push(`[LOW] Potential spam loop - Line ${num}: ${line.trim()}`);
        }
    }
    
    return vulnerabilities.length > 0 ? vulnerabilities.join('\n') : 'None';
}

// ==================== HTTP SERVER ====================
const server = http.createServer(async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    
    if (req.method === 'OPTIONS') {
        res.writeHead(204);
        return res.end();
    }

    if (req.url === '/' || req.url === '/index.html') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        return res.end(INDEX_HTML);
    }

    if (req.url === '/api/analyze' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', async () => {
            try {
                const { code, fileName, useAI } = JSON.parse(body);
                let result;
                if (useAI && code.length > 20) {
                    result = await analyzeWithAI(code, fileName || 'unknown');
                } else {
                    result = analyzeCode(code);
                }
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ result }));
            } catch(e) {
                res.writeHead(400);
                res.end(JSON.stringify({ error: e.message }));
            }
        });
        return;
    }

    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('Alive');
});

// ==================== WEBSOCKET ====================
const wss = new WebSocket.Server({ server });
let robloxSocket = null;
const websiteSockets = [];

function broadcast(data) {
    const msg = JSON.stringify(data);
    websiteSockets.forEach(ws => {
        if (ws.readyState === WebSocket.OPEN) ws.send(msg);
    });
}

wss.on('connection', (ws) => {
    ws.on('message', (raw) => {
        try {
            const msg = JSON.parse(raw.toString());
            
            if (msg.type === 'register_roblox') {
                robloxSocket = ws;
                console.log('[+] Roblox connected');
                broadcast({ type: 'status', message: 'Roblox executor connected' });
                return;
            }
            
            if (msg.type === 'register_website') {
                websiteSockets.push(ws);
                console.log('[+] Website connected');
                if (robloxSocket) ws.send(JSON.stringify({ type: 'status', message: 'Roblox is online' }));
                return;
            }
            
            if (msg.type === 'scan' && robloxSocket) {
                robloxSocket.send(JSON.stringify({ type: 'scan' }));
            }
            
            if (msg.type === 'command' && robloxSocket) {
                robloxSocket.send(JSON.stringify({ type: 'execute', code: msg.code }));
            }
            
            if (msg.type === 'scanResult') {
                broadcast(msg);
            }
            
            if (msg.type === 'execResult') {
                broadcast(msg);
            }
            
        } catch(e) {}
    });
    
    ws.on('close', () => {
        if (ws === robloxSocket) {
            robloxSocket = null;
            broadcast({ type: 'status', message: 'Roblox disconnected' });
        }
        websiteSockets.splice(websiteSockets.indexOf(ws), 1);
    });
});

server.listen(PORT, () => console.log(`[+] Server on port ${PORT}`));
