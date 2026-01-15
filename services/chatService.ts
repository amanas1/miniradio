/**
 * CHAT SERVICE — E2EE Integration Layer
 * 
 * Этот модуль связывает UI с криптографией и WebSocket.
 * Здесь происходит:
 * - Генерация и обмен ключами
 * - Шифрование исходящих сообщений
 * - Расшифровка входящих сообщений
 * 
 * ВАЖНО: Сервер работает только как relay и не видит plaintext.
 */

import { ChatMessage, ChatRequest, ChatSession, UserProfile } from '../types';
import { 
    generateKeyPair, 
    deriveSharedKey, 
    encryptMessage, 
    decryptMessage,
    isCryptoSupported 
} from './cryptoService';
import { e2eeWsService } from './wsService';

// STORAGE KEYS
const KEY_CHATS = 'streamflow_chats_v1';
const KEY_REQUESTS = 'streamflow_requests_v1';
const KEY_MESSAGES = 'streamflow_messages_v1';

// CONSTANTS
const ONE_HOUR_MS = 60 * 60 * 1000;
const MEDIA_TTL_MS = 10 * 1000;

// --- HELPER FUNCTIONS ---

const getStorage = <T>(key: string): T => {
    try {
        const item = localStorage.getItem(key);
        return item ? JSON.parse(item) : (Array.isArray(JSON.parse(item || '[]')) ? [] : {});
    } catch {
        return [] as any;
    }
};

const setStorage = (key: string, data: any) => {
    try {
        localStorage.setItem(key, JSON.stringify(data));
    } catch (e) {
        console.warn("Storage full or error", e);
    }
};

// ============================================================================
// E2EE SESSION MANAGEMENT
// ============================================================================

// Хранилище в памяти (ключи никогда не отправляются на сервер)
interface E2EESession {
    /** Пара ключей текущего пользователя (X25519) */
    keyPair: {
        publicKey: string;
        privateKey: string;
    };
    /** Публичный ключ собеседника */
    peerPublicKey: string | null;
    /** Сессионный ключ для AES-256-GCM (вычисляется через ECDH) */
    sharedKey: CryptoKey | null;
    /** Статус шифрования */
    isSecure: boolean;
    /** ID чата */
    chatId: string;
}

// Храним состояние E2EE в памяти
// ПРИМЕЧАНИЕ: При обновлении страницы ключи теряются (это фича — forward secrecy)
let e2eeSession: E2EESession | null = null;

/**
 * Инициализирует E2EE сессию для чата
 * 
 * ГДЕ: Вызывается -> ChatPanel.tsx при открытии чата
 * 
 * ПОРЯДОК ДЕЙСТВИЙ:
 * 1. Генерируем ключи X25519
 * 2. Подключаемся к WebSocket
 * 3. Отправляем публичный ключ на сервер
 * 4. Ждём публичный ключ от собеседника
 * 5. Вычисляем общий сессионный ключ
 */
export async function initializeE2EESession(
    currentUserId: string, 
    partnerUserId: string,
    chatId: string
): Promise<void> {
    console.log('[E2EE] Инициализация E2EE сессии...');
    
    // Проверяем поддержку криптографии
    if (!isCryptoSupported()) {
        throw new Error('Криптографические алгоритмы не поддерживаются в этом браузере');
    }
    
    // Генерируем пару ключей X25519
    // ГДЕ: Генерация ключей -> cryptoService.ts
    const keyPair = await generateKeyPair();
    console.log('[E2EE] Ключи сгенерированы');
    
    // Инициализируем сессию
    e2eeSession = {
        keyPair: keyPair,
        peerPublicKey: null,
        sharedKey: null,
        isSecure: false,
        chatId: chatId
    };
    
    // Подключаемся к WebSocket и регистрируемся
    await e2eeWsService.connect(currentUserId, chatId);
    console.log('[E2EE] WebSocket подключен');
    
    // Отправляем публичный ключ на сервер
    // СЕРВЕР ПОЛУЧАЕТ: только публичный ключ
    e2eeWsService.sendPublicKey(keyPair.publicKey);
    console.log('[E2EE] Публичный ключ отправлен на сервер');
    
    // Подписываемся на публичный ключ от собеседника
    // ГДЕ: Получение ключа -> wsService.ts -> обработчик в chatService
    const unsubscribe = e2eeWsService.onKeyExchange((peerPublicKey: string) => {
        console.log('[E2EE] Получен публичный ключ от собеседника');
        e2eeSession!.peerPublicKey = peerPublicKey;
        
        // Вычисляем общий сессионный ключ через ECDH
        // ГДЕ: Вычисление ключа -> cryptoService.ts
        deriveSharedKey(keyPair.privateKey, peerPublicKey).then(sharedKey => {
            e2eeSession!.sharedKey = sharedKey;
            e2eeSession!.isSecure = true;
            console.log('[E2EE] Сессионный ключ вычислен. Канал ЗАЩИЩЁН.');
        }).catch(err => {
            console.error('[E2EE] Ошибка вычисления сессионного ключа:', err);
        });
    });
    
    // Подписываемся на входящие зашифрованные сообщения
    e2eeWsService.onMessage((message) => {
        handleIncomingMessage(message);
    });
}

/**
 * Обрабатывает входящее зашифрованное сообщение
 * 
 * ГДЕ: Вызывается -> автоматически при получении через WebSocket
 * 
 * СЕРВЕР ОТПРАВЛЯЕТ: {ciphertext, nonce} — зашифрованные данные
 * МЫ РАСШИФРОВЫВАЕМ: локально, с использованием session key
 */
function handleIncomingMessage(message: {
    fromUserId: string;
    payload: { ciphertext: string; nonce: string };
    timestamp: number;
}): { id: string; senderId: string; text: string; timestamp: number; read: boolean } | null {
    if (!e2eeSession || !e2eeSession.isSecure || !e2eeSession.sharedKey) {
        console.error('[E2EE] Канал не защищён, невозможно расшифровать сообщение');
        return null;
    }
    
    try {
        // Расшифровываем сообщение
        // ГДЕ: Расшифровка -> cryptoService.ts
        const decrypted = await decryptMessage(
            { 
                ciphertext: message.payload.ciphertext, 
                nonce: message.payload.nonce 
            },
            e2eeSession.sharedKey
        );
        
        console.log('[E2EE] Сообщение расшифровано:', decrypted.text);
        
        return {
            id: `msg_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`,
            senderId: message.fromUserId,
            text: decrypted.text,
            timestamp: message.timestamp,
            read: false
        };
    } catch (error) {
        console.error('[E2EE] Ошибка расшифровки:', error);
        return null;
    }
}

/**
 * Отправляет зашифрованное сообщение
 * 
 * ГДЕ: Вызывается -> ChatPanel.tsx при отправке сообщения
 * 
 * ПОРЯДОК:
 * 1. Шифруем текст с помощью session key (AES-256-GCM)
 * 2. Отправляем {ciphertext, nonce} на сервер
 * 3. Сервер пересылает зашифрованные данные собеседнику
 * 
 * СЕРВЕР ВИДИТ: только base64-строки, нечитаемый мусор
 */
export async function sendEncryptedMessage(
    plaintext: string,
    partnerId: string
): Promise<void> {
    if (!e2eeSession || !e2eeSession.isSecure || !e2eeSession.sharedKey) {
        throw new Error('Канал не защищён. Дождитесь установки соединения.');
    }
    
    // Шифруем сообщение
    // ГДЕ: Шифрование -> cryptoService.ts
    const encryptedPayload = await encryptMessage(plaintext, e2eeSession.sharedKey);
    
    console.log('[E2EE] Сообщение зашифровано, отправляем...');
    
    // Отправляем зашифрованное сообщение через WebSocket
    // СЕРВЕР ПОЛУЧАЕТ: {ciphertext, nonce} — нечитаемые данные
    e2eeWsService.sendEncryptedMessage(encryptedPayload, partnerId);
}

/**
 * Проверяет, защищён ли канал
 */
export function isChannelSecure(): boolean {
    return e2eeSession !== null && e2eeSession.isSecure;
}

/**
 * Получает ID текущего чата
 */
export function getCurrentChatId(): string | null {
    return e2eeSession?.chatId || null;
}

/**
 * Закрывает E2EE сессию
 * 
 * ГДЕ: Вызывается -> ChatPanel.tsx при закрытии чата
 * 
 * ВАЖНО: Ключи удаляются из памяти без возможности восстановления
 */
export function closeE2EESession(): void {
    if (e2eeSession) {
        // Обнуляем все ключи
        e2eeSession.keyPair = { publicKey: '', privateKey: '' };
        e2eeSession.peerPublicKey = null;
        e2eeSession.sharedKey = null;
        e2eeSession.isSecure = false;
        e2eeSession = null;
        
        // Отключаем WebSocket
        e2eeWsService.disconnect();
        
        console.log('[E2EE] Сессия закрыта, ключи удалены из памяти');
    }
}

/**
 * Проверяет поддержку криптографии в браузере
 */
export function checkCryptoSupport(): boolean {
    return isCryptoSupported();
}

/**
 * Генерирует криптографически случайный chatId
 */
export function generateChatId(): string {
    const array = new Uint8Array(16);
    window.crypto.getRandomValues(array);
    return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
}

// ============================================================================
// ORIGINAL CHAT SERVICE ( сохраняем для совместимости )
// ============================================================================

export const chatService = {
    // 1. AUTHENTICATION (Guest)
    signInAnonymously: async (): Promise<Partial<UserProfile>> => {
        return new Promise((resolve) => {
            setTimeout(() => {
                const mockUser = {
                    id: 'guest_user_' + Date.now(),
                    name: 'GuestUser',
                    avatar: `https://api.dicebear.com/7.x/avataaars/svg?seed=${Date.now()}`,
                    email: 'guest@streamflow.app',
                    isAuthenticated: true,
                    age: 0,
                    country: '',
                    city: '',
                    gender: 'other' as const,
                    status: 'online' as const,
                    safetyLevel: 'green' as const,
                    blockedUsers: [],
                    bio: 'Verified Guest',
                    hasAgreedToRules: false,
                    filters: { minAge: 18, maxAge: 99, countries: [], languages: [], genders: ['any'], soundEnabled: true }
                };
                resolve(mockUser);
            }, 1500);
        });
    },

    // 2. DISCOVERY & REQUESTS
    sendKnock: (fromUser: UserProfile, toUser: UserProfile): Promise<boolean> => {
        return new Promise((resolve) => {
            const requests = getStorage<ChatRequest[]>(KEY_REQUESTS) || [];
            const existing = requests.find(r => r.fromUserId === fromUser.id && r.toUserId === toUser.id && r.status === 'pending');
            if (existing) {
                resolve(true);
                return;
            }
            const newRequest: ChatRequest = {
                id: `req_${Date.now()}`,
                fromUserId: fromUser.id,
                toUserId: toUser.id,
                status: 'pending',
                timestamp: Date.now()
            };
            setStorage(KEY_REQUESTS, [...requests, newRequest]);
            if (!toUser.id.startsWith('guest_user')) {
                setTimeout(() => {
                    chatService.acceptRequest(newRequest.id, toUser.id, fromUser.id);
                }, 5000);
            }
            resolve(true);
        });
    },

    getIncomingKnocks: (userId: string): ChatRequest[] => {
        const requests = getStorage<ChatRequest[]>(KEY_REQUESTS) || [];
        return requests.filter(r => r.toUserId === userId && r.status === 'pending');
    },

    acceptRequest: (requestId: string, currentUserId: string, partnerId: string): ChatSession => {
        const requests = getStorage<ChatRequest[]>(KEY_REQUESTS) || [];
        const updatedRequests = requests.map(r => r.id === requestId ? { ...r, status: 'accepted' as const } : r);
        setStorage(KEY_REQUESTS, updatedRequests);

        const sessions = getStorage<ChatSession[]>(KEY_CHATS) || [];
        const existingSession = sessions.find(s => s.participants.includes(currentUserId) && s.participants.includes(partnerId));
        if (existingSession) return existingSession;

        const newSession: ChatSession = {
            id: generateChatId(), // Используем криптографически случайный ID
            participants: [currentUserId, partnerId],
            lastMessage: null,
            createdAt: Date.now(),
            updatedAt: Date.now()
        };
        setStorage(KEY_CHATS, [...sessions, newSession]);
        return newSession;
    },

    rejectRequest: (requestId: string) => {
        const requests = getStorage<ChatRequest[]>(KEY_REQUESTS) || [];
        const updated = requests.filter(r => r.id !== requestId);
        setStorage(KEY_REQUESTS, updated);
    },

    getMyChats: (userId: string): ChatSession[] => {
        const sessions = getStorage<ChatSession[]>(KEY_CHATS) || [];
        return sessions
            .filter(s => s.participants.includes(userId))
            .sort((a, b) => b.updatedAt - a.updatedAt);
    },

    // 4. MESSAGING (Optimized with Auto-Delete)
    getMessages: (sessionId: string): ChatMessage[] => {
        let allMessages = getStorage<ChatMessage[]>(KEY_MESSAGES) || [];
        const now = Date.now();
        let hasChanges = false;

        // 1. Filter out messages older than 1 hour completely
        const freshMessages = allMessages.filter(m => {
            if (now - m.timestamp > ONE_HOUR_MS) {
                hasChanges = true;
                return false;
            }
            return true;
        });

        // 2. AUTO-DELETE MEDIA: Remove heavy media data from messages older than 10 seconds.
        const processedMessages = freshMessages.map(m => {
            const age = now - m.timestamp;
            if (age > MEDIA_TTL_MS && (m.image || m.audioBase64)) {
                hasChanges = true;
                return { 
                    ...m, 
                    image: undefined, 
                    audioBase64: undefined, 
                    text: m.text || (m.image ? '📸 Photo deleted (10s limit)' : '🎤 Audio deleted (10s limit)'),
                    isSystem: true
                };
            }
            return m;
        });

        if (hasChanges) {
            setStorage(KEY_MESSAGES, processedMessages);
        }

        return processedMessages
            .filter(m => m.sessionId === sessionId)
            .sort((a, b) => a.timestamp - b.timestamp);
    },

    sendMessage: (sessionId: string, senderId: string, text?: string, image?: string, audio?: string): ChatMessage => {
        const msg: ChatMessage = {
            id: `msg_${Date.now()}`,
            sessionId,
            senderId,
            text,
            image,
            audioBase64: audio,
            timestamp: Date.now(),
            read: false
        };

        const allMessages = getStorage<ChatMessage[]>(KEY_MESSAGES) || [];
        setStorage(KEY_MESSAGES, [...allMessages, msg]);

        const sessions = getStorage<ChatSession[]>(KEY_CHATS) || [];
        const updatedSessions = sessions.map(s => s.id === sessionId ? { ...s, lastMessage: msg, updatedAt: Date.now() } : s);
        setStorage(KEY_CHATS, updatedSessions);

        return msg;
    },

    simulateIncomingKnock: (botUser: UserProfile, targetUserId: string) => {
        const requests = getStorage<ChatRequest[]>(KEY_REQUESTS) || [];
        if (requests.find(r => r.fromUserId === botUser.id && r.toUserId === targetUserId)) return;

        const newRequest: ChatRequest = {
            id: `req_sim_${Date.now()}`,
            fromUserId: botUser.id,
            toUserId: targetUserId,
            status: 'pending',
            timestamp: Date.now()
        };
        setStorage(KEY_REQUESTS, [...requests, newRequest]);
    }
};
