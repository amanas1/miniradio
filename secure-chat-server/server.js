/**
 * SECURE CHAT SERVER — E2EE Relay
 * 
 * ⚠️ ВАЖНЫЕ ОГРАНИЧЕНИЯ (Сервер не может читать сообщения):
 * 
 * ЗАПРЕЩЕНО:
 * - Логировать содержимое сообщений
 * - Хранить plaintext сообщений
 * - Иметь доступ к приватным ключам
 * - Иметь доступ к сессионным ключам
 * - Модифицировать payload
 * 
 * РАЗРЕШЕНО:
 * - Пересылать зашифрованные сообщения (relay)
 * - Хранить временные метаданные (userId -> socket mapping)
 * - Удалять сообщения по TTL
 * - Логировать технические события (connect/disconnect)
 * 
 * АРХИТЕКТУРА:
 * Сервер — это "тупой" relay. Он получает base64-строки и пересылает их.
 * Расшифровка происходит ТОЛЬКО на клиентах.
 */

const WebSocket = require('ws');
const http = require('http');

const PORT = 8080;

// Create HTTP server
const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('E2EE Chat Relay Server\n');
});

// Create WebSocket server
const wss = new WebSocket.Server({ server });

// Хранилище пользователей: userId -> WebSocket
// СЕРВЕР НЕ ХРАНИТ приватные ключи, только маппинг userId -> socket
const connectedUsers = new Map();

// Хранилище чатов: chatId -> Set<userId>
// Для определения получателей сообщений
const chatParticipants = new Map();

// Временная очередь офлайн-сообщений: userId -> Message[]
// Храним ТОЛЬКО зашифрованные данные
const offlineMessages = new Map();

// Конфигурация
const MAX_OFFLINE_QUEUE = 100; // Максимум сообщений на пользователя
const OFFLINE_TTL = 5 * 60 * 1000; // 5 минут TTL для офлайн-сообщений

console.log('🔐 E2EE Chat Relay Server starting...');

// Периодическая очистка старых офлайн-сообщений
setInterval(() => {
    const now = Date.now();
    let totalCleaned = 0;
    
    for (const [userId, messages] of offlineMessages.entries()) {
        const filtered = messages.filter(msg => {
            const age = now - msg.timestamp;
            return age < OFFLINE_TTL;
        });
        
        const removed = messages.length - filtered.length;
        if (removed > 0) {
            totalCleaned += removed;
            if (filtered.length === 0) {
                offlineMessages.delete(userId);
            } else {
                offlineMessages.set(userId, filtered.slice(0, MAX_OFFLINE_QUEUE));
            }
        }
    }
    
    if (totalCleaned > 0 || offlineMessages.size > 0) {
        console.log(`📊 Active: ${connectedUsers.size} users, ${chatParticipants.size} chats, ${offlineMessages.size} offline queues`);
    }
}, 60000);

/**
 * Отправляет сообщение конкретному пользователю
 * СЕРВЕР ОТПРАВЛЯЕТ: только encrypted payload
 * СЕРВЕР НЕ МОЖЕТ: расшифровать или прочитать сообщение
 */
function sendToUser(userId, data) {
    const client = connectedUsers.get(userId);
    
    if (client && client.readyState === WebSocket.OPEN) {
        client.send(JSON.stringify(data));
        console.log(`📤 Relayed to ${userId}: ${data.type}`);
        return true;
    } else {
        // Пользователь офлайн — сохраняем зашифрованное сообщение
        if (!offlineMessages.has(userId)) {
            offlineMessages.set(userId, []);
        }
        
        const queue = offlineMessages.get(userId);
        if (queue.length >= MAX_OFFLINE_QUEUE) {
            queue.shift(); // Удаляем oldest
        }
        
        // СЕРВЕР ХРАНИТ ТОЛЬКО ЗАШИФРОВАННЫЕ ДАННЫЕ
        queue.push({
            ...data,
            timestamp: Date.now()
        });
        
        console.log(`📦 Queued for ${userId}: ${data.type} (queue: ${queue.length})`);
        return false;
    }
}

/**
 * Отправляет сообщение всем участникам чата, кроме отправителя
 */
function broadcastToChat(chatId, data, excludeUserId = null) {
    const participants = chatParticipants.get(chatId);
    if (!participants) {
        console.log(`⚠️ Chat ${chatId} not found`);
        return;
    }
    
    for (const userId of participants) {
        if (userId !== excludeUserId) {
            sendToUser(userId, data);
        }
    }
}

wss.on('connection', (ws) => {
    let userId = null;
    let currentChatId = null;

    console.log('🔌 New client connected');

    ws.on('message', (message) => {
        try {
            const data = JSON.parse(message.toString());
            
            // СЕРВЕР НЕ ЧИТАЕТ payload — только определяет тип сообщения
            switch (data.type) {
                case 'register':
                    // Регистрация пользователя в системе
                    userId = data.userId;
                    currentChatId = data.chatId;
                    
                    connectedUsers.set(userId, ws);
                    
                    // Добавляем в участников чата
                    if (!chatParticipants.has(currentChatId)) {
                        chatParticipants.set(currentChatId, new Set());
                    }
                    chatParticipants.get(currentChatId).add(userId);
                    
                    console.log(`✅ User ${userId} registered for chat ${currentChatId}`);
                    console.log(`   Total users: ${connectedUsers.size}, Chat participants: ${chatParticipants.get(currentChatId).size}`);
                    
                    // Подтверждение регистрации
                    ws.send(JSON.stringify({
                        type: 'registered',
                        success: true,
                        userId: userId
                    }));
                    
                    // Доставляем накопленные офлайн-сообщения
                    // СЕРВЕР ДОСТАВЛЯЕТ ТОЛЬКО ЗАШИФРОВАННЫЕ ДАННЫЕ
                    const queued = offlineMessages.get(userId);
                    if (queued && queued.length > 0) {
                        console.log(`📬 Delivering ${queued.length} encrypted messages to ${userId}`);
                        queued.forEach(msg => {
                            ws.send(JSON.stringify(msg));
                        });
                        offlineMessages.set(userId, []);
                    }
                    break;

                case 'key_exchange':
                    // Обмен публичными ключами
                    // СЕРВЕР ПОЛУЧАЕТ: только публичный ключ (base64)
                    // СЕРВЕР ПЕРЕСЫЛАЕТ: публичный ключ собеседнику
                    // СЕРВЕР НЕ МОЖЕТ: использовать ключ для расшифровки
                    
                    console.log(`🔑 Key exchange: ${data.userId} in chat ${data.chatId}`);
                    
                    // Находим других участников чата и отправляем им публичный ключ
                    const chatPeers = chatParticipants.get(data.chatId);
                    if (chatPeers) {
                        for (const peerId of chatPeers) {
                            if (peerId !== data.userId) {
                                // Пересылаем публичный ключ собеседнику
                                ws.send(JSON.stringify({
                                    type: 'key_exchange',
                                    userId: data.userId,
                                    publicKey: data.publicKey,
                                    chatId: data.chatId
                                }));
                                console.log(`   → Sent ${data.userId}'s key to ${peerId}`);
                            }
                        }
                    }
                    
                    // Подтверждение для отправителя
                    ws.send(JSON.stringify({
                        type: 'key_exchange_confirm',
                        userId: data.userId,
                        chatId: data.chatId
                    }));
                    break;

                case 'encrypted_message':
                    // Пересылка зашифрованного сообщения
                    // СЕРВЕР ПОЛУЧАЕТ: {ciphertext, nonce} — нечитаемые данные
                    // СЕРВЕР ПЕРЕСЫЛАЕТ: те же данные, без изменений
                    // СЕРВЕР НЕ МОЖЕТ: расшифровать или прочитать сообщение
                    
                    // console.log(`📨 Encrypted message from ${data.fromUserId} to ${data.toUserId}`);
                    // console.log(`   Ciphertext length: ${data.payload.ciphertext.length} chars`);
                    
                    // Отправляем зашифрованное сообщение получателю
                    sendToUser(data.toUserId, data);
                    
                    // Подтверждение отправителю
                    ws.send(JSON.stringify({
                        type: 'message_sent',
                        success: true,
                        timestamp: data.timestamp
                    }));
                    break;

                case 'ping':
                    // Keep-alive ping
                    ws.send(JSON.stringify({ type: 'pong', timestamp: Date.now() }));
                    break;

                default:
                    console.log(`⚠️ Unknown message type: ${data.type}`);
            }
        } catch (error) {
            console.error('❌ Error processing message:', error.message);
            ws.send(JSON.stringify({
                type: 'error',
                message: 'Invalid message format'
            }));
        }
    });

    ws.on('close', () => {
        if (userId) {
            connectedUsers.delete(userId);
            
            if (currentChatId) {
                const participants = chatParticipants.get(currentChatId);
                if (participants) {
                    participants.delete(userId);
                    if (participants.size === 0) {
                        chatParticipants.delete(currentChatId);
                    }
                }
            }
            
            console.log(`👋 User ${userId} disconnected`);
            console.log(`   Remaining users: ${connectedUsers.size}`);
        }
    });

    ws.on('error', (error) => {
        console.error(`💥 WebSocket error for user ${userId || 'unknown'}:`, error.message);
    });
});

// Graceful shutdown
process.on('SIGTERM', () => {
    console.log('🛑 Received SIGTERM, closing server...');
    wss.close(() => {
        server.close(() => {
            console.log('👋 Server closed');
            process.exit(0);
        });
    });
});

process.on('SIGINT', () => {
    console.log('🛑 Received SIGINT, closing server...');
    wss.close(() => {
        server.close(() => {
            console.log('👋 Server closed');
            process.exit(0);
        });
    });
});

server.listen(PORT, () => {
    console.log(`✅ E2EE Relay Server running on ws://localhost:${PORT}`);
    console.log(`📊 Ready for encrypted connections...`);
    console.log('');
    console.log('⚠️  SECURITY NOTICE:');
    console.log('   - Server CANNOT read messages (encrypted with AES-256-GCM)');
    console.log('   - Server stores NO private keys');
    console.log('   - Server forwards only base64-encoded ciphertext');
});
