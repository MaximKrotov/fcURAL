// db.js - Подключение к базе данных PostgreSQL
const { Pool } = require('pg');

const pool = new Pool({
    host: 'localhost',
    port: 5432,
    database: 'Ural_FC_DB',
    user: 'postgres',
    password: '01032009f', 
});

// Функция для создания дополнительных таблиц (если их нет)
const initTables = async () => {
    try {
        // Таблица для хранения сессий/токенов (опционально)
        await pool.query(`
            CREATE TABLE IF NOT EXISTS user_sessions (
                session_id SERIAL PRIMARY KEY,
                account_id INTEGER REFERENCES accounts(account_id),
                token VARCHAR(500) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP
            );
        `);
        
        // Обновляем таблицу accounts, добавляем поле для JWT токена
        await pool.query(`
            ALTER TABLE accounts 
            ADD COLUMN IF NOT EXISTS jwt_token VARCHAR(500),
            ADD COLUMN IF NOT EXISTS last_login TIMESTAMP;
        `);
        
        // Обновляем существующих пользователей: хэшируем пароли (если они еще не хэшированы)
        const result = await pool.query(`
            SELECT account_id, password_hash FROM accounts WHERE password_hash NOT LIKE '$2a$%'
        `);
        
        for (const user of result.rows) {
            const bcrypt = require('bcryptjs');
            const hashedPassword = await bcrypt.hash(user.password_hash, 10);
            await pool.query(`UPDATE accounts SET password_hash = $1 WHERE account_id = $2`, 
                [hashedPassword, user.account_id]);
        }
        
        console.log('✅ Таблицы инициализированы');
    } catch (err) {
        console.log('⚠️ Таблицы уже существуют или ошибка:', err.message);
    }
};

pool.connect(async (err, client, release) => {
    if (err) {
        console.error('❌ Ошибка подключения к PostgreSQL:', err.stack);
    } else {
        console.log('✅ Подключение к PostgreSQL установлено');
        await initTables();
        release();
    }
});

module.exports = pool;