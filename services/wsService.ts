/**
 * WebSocket Service — E2EE Communication Layer
 * 
 * ОБЯЗАТЕЛЬНО: Этот модуль работает ТОЛЬКО с зашифрованными данными.
 * Сервер получает только ciphertext, расшифровка происходит исключительно на клиенте.
 * 
 * ПОТОК ДАННЫХ:
 * 1. Key Exchange: клиент -> сервер (публичный ключ)
 * 2. Key Exchange: сервер -> клиент (публичный ключ собеседника)
 * 3. Encrypted Message: клиент -> сервер (ciphertext + nonce)
 * 4. Encrypted Message: сервер -> клиент (ciphertext + nonce)
 * 
 * СЕРВЕР ВИДИТ: только base64-строки, нечитаемый мусор
 */

type MessageHandler = (message: EncryptedMessage) => void;
type KeyExchangeHandler = (publicKey: string) => void;
type ConnectionHandler = (connected: boolean) => void;

interface EncryptedMessage {
    type: 'encrypted_message';
    fromUserId: string;
    toUserId: string;
    payload: {
        ciphertext: string;
        nonce: string;
    };
    timestamp: number;
}

interface KeyExchangeMessage {
    type: 'key_exchange';
    userId: string;
    publicKey: string;
    chatId: string; // Для идентификации чата
}

interface KeyExchangeConfirmation {
    type: 'key_exchange_confirm';
    userId: string;
    chatId: string;
}

interface MessageSentConfirmation {
    type: 'message_sent';
    success: boolean;
    timestamp: number;
}

interface RegistrationConfirmation {
    type: 'registered';
    success: boolean;
    userId: string;
}

class E2EEWebSocketService {
    private ws: WebSocket | null = null;
    private userId: string | null = null;
    private chatId: string | null = null;
    private messageHandlers: Set<MessageHandler> = new Set();
    private keyHandlers: Set<KeyExchangeHandler> = new Set();
    private connectionHandlers: Set<ConnectionHandler> = new Set();
    private reconnectAttempts = 0;
    private maxReconnectAttempts = 5;
    private reconnectDelay = 1000;
    private isIntentionallyClosed = false;
    private serverUrl = 'ws://localhost:8080';

    /**
     * Подключается к серверу и регистрирует пользователя
     * 
     * ГДЕ: Вызывается -> ChatPanel.tsx при аутентификации
     */
    connect(userId: string, chatId: string): Promise<void> {
        return new Promise((resolve, reject) => {
            this.userId = userId;
            this.chatId = chatId;
            this.isIntentionallyClosed = false;
            
            try {
                console.log(`[E2EE-WS] Подключение к ${this.serverUrl} для user=${userId}, chat=${chatId}`);
                this.ws = new WebSocket(this.serverUrl);
                this.ws.binaryType = 'arraybuffer';

                const connectionTimeout = setTimeout(() => {
                    if (this.ws && this.ws.readyState !== WebSocket.OPEN) {
                        this.ws.close();
                        reject(new Error('Connection timeout'));
                    }
                }, 5000);

                this.ws.onopen = () => {
                    clearTimeout(connectionTimeout);
                    console.log(`[E2EE-WS] Соединение установлено, регистрируем пользователя`);
                    this.reconnectAttempts = 0;
                    
                    // Регистрируем пользователя с chatId
                    this.send({
                        type: 'register',
                        userId: userId,
                        chatId: chatId
                    });

                    resolve();
                };

                this.ws.onmessage = (event) => {
                    try {
                        const data = JSON.parse(event.data.toString());
                        this.handleMessage(data);
                    } catch (error) {
                        console.error('[E2EE-WS] Ошибка парсинга сообщения:', error);
                    }
                };

                this.ws.onclose = (event) => {
                    clearTimeout(connectionTimeout);
                    console.log(`[E2EE-WS] Соединение закрыто: ${event.code}`);
                    
                    // Уведомляем обработчики о разрыве
                    this.connectionHandlers.forEach(h => h(false));
                    
                    if (!this.isIntentionallyClosed) {
                        this.attemptReconnect();
                    }
                };

                this.ws.onerror = (error) => {
                    clearTimeout(connectionTimeout);
                    console.error('[E2EE-WS] Ошибка WebSocket:', error);
                    reject(error);
                };

            } catch (error) {
                reject(error);
            }
        });
    }

    /**
     * Обрабатывает входящие сообщения от сервера
     * 
     * СЕРВЕР ОТПРАВЛЯЕТ ТОЛЬКО:
     * - key_exchange (публичный ключ собеседника)
     * - encrypted_message (зашифрованное сообщение)
     * 
     * ВАЖНО: Сервер не может расшифровать сообщения, он только форвардит их.
     */
    private handleMessage(data: RegistrationConfirmation | MessageSentConfirmation | EncryptedMessage | KeyExchangeMessage | KeyExchangeConfirmation | { type: string; [key: string]: any }): void {
        switch (data.type) {
            case 'registered':
                console.log('[E2EE-WS] Успешно зарегистрирован на сервере');
                this.connectionHandlers.forEach(h => h(true));
                break;

            case 'key_exchange':
                // Получен публичный ключ от собеседника
                console.log(`[E2EE-WS] Получен публичный ключ от ${data.userId}`);
                this.keyHandlers.forEach(handler => {
                    try {
                        handler(data.publicKey);
                    } catch (error) {
                        console.error('[E2EE-WS] Ошибка в обработчике ключа:', error);
                    }
                });
                break;

            case 'key_exchange_confirm':
                // Сервер подтвердил получение нашего публичного ключа
                console.log(`[E2EE-WS] Сервер подтвердил регистрацию ключа для чата ${data.chatId}`);
                break;

            case 'encrypted_message':
                // Получено зашифрованное сообщение
                // СЕРВЕР НЕ МОЖЕТ ЧИТАТЬ ЕГО — мы расшифруем локально
                console.log(`[E2EE-WS] Получено зашифрованное сообщение от ${data.fromUserId}`);
                this.messageHandlers.forEach(handler => {
                    try {
                        handler(data as EncryptedMessage);
                    } catch (error) {
                        console.error('[E2EE-WS] Ошибка в обработчике сообщения:', error);
                    }
                });
                break;

            case 'message_sent':
                console.log(`[E2EE-WS] Сообщение доставлено: ${(data as MessageSentConfirmation).success}`);
                break;

            case 'pong':
                // Keep-alive ответ
                break;

            case 'error':
                console.error('[E2EE-WS] Ошибка сервера:', (data as any).message);
                break;

            default:
                console.log('[E2EE-WS] Неизвестный тип сообщения:', (data as any).type);
        }
    }

    /**
     * Отправляет публичный ключ на сервер для обмена с собеседником
     * 
     * ГДЕ: Вызывается -> chatService.ts после генерации ключей
     * 
     * СЕРВЕР ПОЛУЧАЕТ: только публичный ключ (не приватный!)
     */
    sendPublicKey(publicKey: string): void {
        if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
            console.error('[E2EE-WS] Не подключен к серверу');
            return;
        }

        if (!this.userId || !this.chatId) {
            console.error('[E2EE-WS] userId или chatId не установлены');
            return;
        }

        console.log(`[E2EE-WS] Отправляем публичный ключ на сервер`);
        this.send({
            type: 'key_exchange',
            userId: this.userId,
            publicKey: publicKey,
            chatId: this.chatId
        });
    }

    /**
     * Отправляет зашифрованное сообщение на сервер
     * 
     * ГДЕ: Вызывается -> chatService.ts после шифрования сообщения
     * 
     * СЕРВЕР ПОЛУЧАЕТ: только ciphertext + nonce (нечитаемые данные)
     * СЕРВЕР НЕ МОЖЕТ: расшифровать сообщение
     */
    sendEncryptedMessage(payload: { ciphertext: string; nonce: string }, toUserId: string): void {
        if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
            console.error('[E2EE-WS] Не подключен к серверу');
            return;
        }

        if (!this.userId) {
            console.error('[E2EE-WS] userId не установлен');
            return;
        }

        const message: EncryptedMessage = {
            type: 'encrypted_message',
            fromUserId: this.userId,
            toUserId: toUserId,
            payload: payload,
            timestamp: Date.now()
        };

        this.send(message);
    }

    /**
     * Отправляет данные на сервер
     * 
     * ВАЖНО: Сервер получает ТОЛЬКО зашифрованные данные
     */
    private send(data: object): void {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
            this.ws.send(JSON.stringify(data));
        } else {
            console.error('[E2EE-WS] Не удалось отправить: WebSocket не подключен');
        }
    }

    /**
     * Подписка на входящие зашифрованные сообщения
     * 
     * ГДЕ: Вызывается -> chatService.ts при инициализации чата
     * 
     * ОБРАБОТЧИК ПОЛУЧАЕТ: зашифрованное сообщение
     * ОБРАБОТЧИК ДОЛЖЕН: расшифровать его локально
     */
    onMessage(handler: MessageHandler): () => void {
        this.messageHandlers.add(handler);
        
        // Возвращает функцию отписки
        return () => {
            this.messageHandlers.delete(handler);
        };
    }

    /**
     * Подписка на публичный ключ собеседника
     * 
     * ГДЕ: Вызывается -> chatService.ts при инициализации чата
     * 
     * ОБРАБОТЧИК ПОЛУЧАЕТ: публичный ключ (не приватный!)
     * ОБРАБОТЧИК ДОЛЖЕН: вычислить session key через ECDH
     */
    onKeyExchange(handler: KeyExchangeHandler): () => void {
        this.keyHandlers.add(handler);
        
        return () => {
            this.keyHandlers.delete(handler);
        };
    }

    /**
     * Подписка на изменения статуса соединения
     */
    onConnectionChange(handler: ConnectionHandler): () => void {
        this.connectionHandlers.add(handler);
        
        return () => {
            this.connectionHandlers.delete(handler);
        };
    }

    /**
     * Отключается от сервера
     * 
     * ГДЕ: Вызывается -> ChatPanel.tsx при закрытии чата
     */
    disconnect(): void {
        this.isIntentionallyClosed = true;
        
        if (this.ws) {
            this.ws.close();
            this.ws = null;
        }
        
        this.userId = null;
        this.chatId = null;
        this.messageHandlers.clear();
        this.keyHandlers.clear();
        this.connectionHandlers.clear();
    }

    /**
     * Проверяет, подключен ли к серверу
     */
    isConnected(): boolean {
        return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
    }

    /**
     * Получает chatId
     */
    getChatId(): string | null {
        return this.chatId;
    }

    /**
     * Получает userId
     */
    getUserId(): string | null {
        return this.userId;
    }

    /**
     * Пытается переподключиться при разрыве связи
     */
    private attemptReconnect(): void {
        if (this.reconnectAttempts >= this.maxReconnectAttempts) {
            console.error('[E2EE-WS] Достигнуто максимальное количество попыток переподключения');
            return;
        }

        this.reconnectAttempts++;
        const delay = this.reconnectDelay * Math.pow(2, this.reconnectAttempts - 1);
        
        console.log(`[E2EE-WS] Попытка переподключения ${this.reconnectAttempts}/${this.maxReconnectAttempts} через ${delay}мс...`);

        setTimeout(() => {
            if (this.userId && this.chatId && !this.isIntentionallyClosed) {
                this.connect(this.userId, this.chatId).catch(error => {
                    console.error('[E2EE-WS] Переподключение не удалось:', error);
                });
            }
        }, delay);
    }

    /**
     * Отправляет ping для поддержания соединения
     */
    ping(): void {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
            this.send({ type: 'ping' });
        }
    }
}

// Экспортируем синглтон
export const e2eeWsService = new E2EEWebSocketService();
export default e2eeWsService;
