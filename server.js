const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = 'blog-app-jwt-secret-token-key-2026';

// Local Memory Storage Arrays
let USERS = [];
let POSTS = [
    { id: '1', title: 'Getting Started with Modern JavaScript', content: 'Modern JavaScript features cleaner paradigms like async/await, optional chaining, and modular structures that improve app reliability.', author: 'Admin', authorId: '0', createdAt: new Date() }
];

// Middlewares
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Security Middleware to Enforce Protected Routes
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) return res.status(401).json({ error: 'Access denied. Authenticating token missing.' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Expired or invalid security credentials.' });
        req.user = user;
        next();
    });
};

// --- AUTHENTICATION MODULE ---
app.post('/api/auth/register', async (req, res) => {
    try {
        const { username, password } = req.body;
        if (!username || !password || password.length < 6) {
            return res.status(400).json({ error: 'Username and a 6+ character password are required.' });
        }

        if (USERS.find(u => u.username.toLowerCase() === username.toLowerCase())) {
            return res.status(400).json({ error: 'Username is already taken.' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);
        const newUser = { id: Date.now().toString(), username, password: hashedPassword };
        USERS.push(newUser);

        res.status(201).json({ message: 'Registration complete.' });
    } catch (err) {
        res.status(500).json({ error: 'Server authentication pipeline error.' });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        const user = USERS.find(u => u.username.toLowerCase() === username.toLowerCase());
        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(400).json({ error: 'Invalid username or password configuration.' });
        }

        const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '12h' });
        res.json({ token, username: user.username });
    } catch (err) {
        res.status(500).json({ error: 'Server login processing error.' });
    }
});

// --- PUBLIC BLOG ROUTE ---
app.get('/api/posts', (req, res) => {
    const sortedPosts = [...POSTS].sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    res.json(sortedPosts);
});

// --- PROTECTED BLOG CRUD MODULES ---
app.post('/api/posts', authenticateToken, (req, res) => {
    const { title, content } = req.body;
    if (!title || !content) return res.status(400).json({ error: 'Title and content fields are required.' });

    const newPost = {
        id: Date.now().toString(),
        title: title.trim(),
        content: content.trim(),
        author: req.user.username,
        authorId: req.user.id,
        createdAt: new Date()
    };
    POSTS.push(newPost);
    res.status(201).json(newPost);
});

app.put('/api/posts/:id', authenticateToken, (req, res) => {
    const { title, content } = req.body;
    const post = POSTS.find(p => p.id === req.params.id);

    if (!post) return res.status(404).json({ error: 'Blog post target not located.' });
    if (post.authorId !== req.user.id) return res.status(432).json({ error: 'Unauthorized alteration request.' });

    if (title) post.title = title.trim();
    if (content) post.content = content.trim();

    res.json(post);
});

app.delete('/api/posts/:id', authenticateToken, (req, res) => {
    const initialLength = POSTS.length;
    POSTS = POSTS.filter(p => !(p.id === req.params.id && p.authorId === req.user.id));

    if (POSTS.length === initialLength) {
        return res.status(404).json({ error: 'Post missing or authorization parameters mismatch.' });
    }
    res.json({ message: 'Post dropped successfully.' });
});

// Express 5 strict catch-all routing format
app.use((req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => console.log(`Blog backend active on execution port: ${PORT}`));