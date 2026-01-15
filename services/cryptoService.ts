/**
 * CRYPTO SERVICE — E2EE Core
 * 
 * Этот модуль выполняет ВСЮ криптографию на стороне клиента.
 * Сервер НЕ имеет доступа к приватным ключам и не может расшифровать сообщения.
 * 
 * АЛГОРИТМЫ:
 * - X25519 (Curve25519) для обмена ключами (ECDH)
 * - AES-256-GCM для шифрования сообщений
 * 
 * ВАЖНО: Все ключи генерируются локально и никогда не покидают устройство.
 */

// Используем нативный Web Crypto API для максимальной безопасности
// Web Crypto API доступен во всех современных браузерах и не требует внешних библиотек

export interface KeyPair {
    /** Публичный ключ — можно безопасно передавать через сервер */
    publicKey: string; // base64-encoded
    /** Приватный ключ — НИКОГДА не отправляется на сервер */
    privateKey: string; // base64-encoded, только в памяти клиента
}

export interface EncryptedPayload {
    /** Зашифрованное сообщение в base64 */
    ciphertext: string;
    /** Nonce (IV) для AES-GCM — 12 байт, уникален для каждого сообщения */
    nonce: string;
}

export interface DecryptedMessage {
    /** Расшифрованный текст сообщения */
    text: string;
    /** Временная метка сообщения */
    timestamp: number;
}

/**
 * Генерирует новую пару ключей X25519 для пользователя
 * 
 * ГДЕ: Создается ключ -> clients/wsService.ts при подключении
 * ГДЕ: Создается ключ -> chatService.ts при инициализации чата
 */
export async function generateKeyPair(): Promise<KeyPair> {
    // Генерируем пару ключей X25519
    // Curve25519 — современный стандарт для асимметричного шифрования
    const keyPair = await window.crypto.subtle.generateKey(
        {
            name: 'ECDH',
            namedCurve: 'X25519', // Curve25519 — тот же алгоритм, другое название в Web Crypto
        },
        true, // Ключи можно экспортировать
        ['deriveBits', 'deriveKey']
    );

    // Экспортируем приватный ключ в формат JWK для хранения в памяти
    const privateKeyJWK = await window.crypto.subtle.exportKey('jwk', keyPair.privateKey);
    const publicKeyJWK = await window.crypto.subtle.exportKey('jwk', keyPair.publicKey);

    // Кодируем в base64 для передачи/хранения
    return {
        publicKey: base64UrlEncode(JSON.stringify(publicKeyJWK)),
        privateKey: base64UrlEncode(JSON.stringify(privateKeyJWK)),
    };
}

/**
 * Вычисляет общий сессионный ключ через ECDH
 * 
 * МАТЕМАТИКА:
 * shared_key = ECDH(local_private_key, remote_public_key)
 *           = ECDH(remote_private_key, local_public_key)
 * 
 * Оба клиента получают одинаковый результат без передачи секрета по сети.
 * 
 * ГДЕ: Вызывается -> chatService.ts при получении публичного ключа собеседника
 */
export async function deriveSharedKey(
    localPrivateKeyBase64: string, 
    remotePublicKeyBase64: string
): Promise<CryptoKey> {
    // Импортируем локальный приватный ключ
    const localPrivateKeyJWK = JSON.parse(base64UrlDecode(localPrivateKeyBase64));
    const localPrivateKey = await window.crypto.subtle.importKey(
        'jwk',
        localPrivateKeyJWK,
        { name: 'ECDH', namedCurve: 'X25519' },
        true,
        ['deriveBits', 'deriveKey']
    );

    // Импортируем публичный ключ собеседника
    const remotePublicKeyJWK = JSON.parse(base64UrlDecode(remotePublicKeyBase64));
    const remotePublicKey = await window.crypto.subtle.importKey(
        'jwk',
        remotePublicKeyJWK,
        { name: 'ECDH', namedCurve: 'X25519' },
        true,
        []
    );

    // Вычисляем общий секрет (256 бит)
    const sharedBits = await window.crypto.subtle.deriveBits(
        { name: 'ECDH', public: remotePublicKey },
        localPrivateKey,
        256 // 256 бит для AES-256
    );

    // Преобразуем биты в криптографический ключ AES-GCM
    const sharedKey = await window.crypto.subtle.importKey(
        'raw',
        sharedBits,
        { name: 'AES-GCM', length: 256 },
        false, // Ключ нельзя экспортировать
        ['encrypt', 'decrypt']
    );

    return sharedKey;
}

/**
 * Шифрует сообщение с использованием AES-256-GCM
 * 
 * AES-GCM — authenticated encryption с дополнительной проверкой целостности.
 * Если сообщение было изменено при передаче, расшифровка не удастся.
 * 
 * ГДЕ: Вызывается -> chatService.ts перед отправкой сообщения
 */
export async function encryptMessage(
    plaintext: string, 
    sharedKey: CryptoKey
): Promise<EncryptedPayload> {
    // Генерируем уникальный nonce (12 байт) для каждого сообщения
    // Это критически важно для безопасности AES-GCM
    const nonce = window.crypto.getRandomValues(new Uint8Array(12));

    // Кодируем текст в UTF-8
    const encoder = new TextEncoder();
    const plaintextBytes = encoder.encode(plaintext);

    // Шифруем с использованием AES-256-GCM
    const ciphertext = await window.crypto.subtle.encrypt(
        {
            name: 'AES-GCM',
            iv: nonce,
            tagLength: 128, // 128-битный тег аутентификации
        },
        sharedKey,
        plaintextBytes
    );

    return {
        ciphertext: base64UrlEncode(new Uint8Array(ciphertext)),
        nonce: base64UrlEncode(nonce),
    };
}

/**
 * Расшифровывает сообщение с использованием AES-256-GCM
 * 
 * ВАЖНО: Если тег аутентификации не совпадает (сообщение изменено),
 * функция выбросит ошибку и сообщение не будет расшифровано.
 * 
 * ГДЕ: Вызывается -> chatService.ts при получении сообщения
 */
export async function decryptMessage(
    payload: EncryptedPayload, 
    sharedKey: CryptoKey
): Promise<DecryptedMessage> {
    const ciphertext = new Uint8Array(base64UrlDecode(payload.ciphertext));
    const nonce = new Uint8Array(base64UrlDecode(payload.nonce));

    // Расшифровываем
    const decrypted = await window.crypto.subtle.decrypt(
        {
            name: 'AES-GCM',
            iv: nonce,
            tagLength: 128,
        },
        sharedKey,
        ciphertext
    );

    // Декодируем из UTF-8
    const decoder = new TextDecoder();
    const text = decoder.decode(decrypted);

    return { text, timestamp: Date.now() };
}

/**
 * Вспомогательные функции для base64 кодирования/декодирования
 * Используем URL-safe base64 без специальных символов
 */

// Кодирует Uint8Array в URL-safe base64 строку
function base64UrlEncode(data: Uint8Array | string): string {
    let binary: string;
    if (typeof data === 'string') {
        binary = data;
    } else {
        let str = '';
        const len = data.byteLength;
        for (let i = 0; i < len; i++) {
            str += String.fromCharCode(data[i]);
        }
        binary = str;
    }
    
    // Стандартный base64
    const base64 = btoa(binary);
    
    // Конвертируем в URL-safe формат: заменяем + на -, / на _, удаляем =
    return base64
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
}

// Декодирует URL-safe base64 строку обратно в строку
function base64UrlDecode(base64Url: string): string {
    // Добавляем обратно padding = если был удален
    let base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
    const padding = base64.length % 4;
    if (padding) {
        base64 += '='.repeat(4 - padding);
    }
    
    const binary = atob(base64);
    return binary;
}

/**
 * Проверяет, поддерживает ли браузер необходимые криптографические алгоритмы
 */
export function isCryptoSupported(): boolean {
    return !!(
        window.crypto &&
        window.crypto.subtle &&
        window.crypto.getRandomValues
    );
}
