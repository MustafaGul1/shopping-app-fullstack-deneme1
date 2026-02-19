require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(express.json());

// ==========================================
// 🔗 VERİTABANI BAĞLANTISI
// ==========================================
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('✅ MongoDB Bağlandı!'))
  .catch(err => console.error('❌ Bağlantı Hatası:', err));

// ==========================================
// 👤 KULLANICI (USER) ŞEMASI
// ==========================================
const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  passwordHash: { type: String, required: true },
  createdAt: { type: Date, default: Date.now }
});
const User = mongoose.model('User', userSchema);

// ==========================================
// 🔐 AUTH (KAYIT VE GİRİŞ) API'LERİ
// ==========================================
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    const existingUser = await User.findOne({ email });
    if (existingUser) return res.status(400).json({ error: 'Bu email zaten kullanılıyor!' });

    const salt = bcrypt.genSaltSync(10);
    const hashedPassword = bcrypt.hashSync(password, salt);

    const newUser = await User.create({ name, email, passwordHash: hashedPassword });
    res.status(201).json({ message: 'Kayıt başarılı!', userId: newUser._id });
  } catch (err) {
    res.status(500).json({ error: 'Kayıt hatası' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(401).json({ error: 'Kullanıcı bulunamadı!' });

    const isPasswordCorrect = bcrypt.compareSync(password, user.passwordHash);
    if (!isPasswordCorrect) return res.status(401).json({ error: 'Şifre hatalı!' });

    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ message: 'Giriş başarılı!', token, user: { id: user._id, name: user.name, email: user.email }});
  } catch (err) {
    res.status(500).json({ error: 'Giriş hatası' });
  }
});

// ==========================================
// 🛡️ GÜVENLİK GÖREVLİSİ (MIDDLEWARE)
// ==========================================
const verifyToken = (req, res, next) => {
  const authHeader = req.header('Authorization');
  if (!authHeader) return res.status(401).json({ error: 'Erişim reddedildi!' });

  const token = authHeader.split(' ')[1];
  try {
    const verified = jwt.verify(token, process.env.JWT_SECRET);
    req.user = verified;
    next();
  } catch (err) {
    res.status(400).json({ error: 'Geçersiz bilet!' });
  }
};

// ==========================================
// 📦 ÜRÜN ŞEMASI VE KORUMALI API'LER
// ==========================================
const itemSchema = new mongoose.Schema({
  userId: { type: String, required: true }, // Kimin ürünü?
  name: String,
  price: Number,
  category: String,
  quantity: { type: Number, default: 1 },
  isFavorite: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now }
});
const Item = mongoose.model('Item', itemSchema);

app.get('/api/items', verifyToken, async (req, res) => {
  try {
    const items = await Item.find({ userId: req.user.userId }).sort({ createdAt: -1 });
    res.json(items);
  } catch (err) {
    res.status(500).json({ error: 'Hata' });
  }
});

app.post('/api/items', verifyToken, async (req, res) => {
  try {
    const { name, price, category, quantity } = req.body;
    const newItem = await Item.create({ userId: req.user.userId, name, price, category, quantity });
    res.status(201).json(newItem);
  } catch (err) {
    res.status(500).json({ error: 'Hata' });
  }
});

app.put('/api/items/:id', verifyToken, async (req, res) => {
  try {
    const updated = await Item.findOneAndUpdate({ _id: req.params.id, userId: req.user.userId }, req.body, { new: true });
    if (!updated) return res.status(404).json({ error: 'Bulunamadı' });
    res.json(updated);
  } catch (err) {
    res.status(500).json({ error: 'Hata' });
  }
});

app.delete('/api/items/:id', verifyToken, async (req, res) => {
  try {
    const deleted = await Item.findOneAndDelete({ _id: req.params.id, userId: req.user.userId });
    if (!deleted) return res.status(404).json({ error: 'Bulunamadı' });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Hata' });
  }
});

// ==========================================
// 🚀 SUNUCUYU BAŞLAT
// ==========================================
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 Server çalışıyor: Port ${PORT}`);
});