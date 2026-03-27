
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const multer = require('multer');
const { v4: uuidv4 } = require('uuid');
const path = require('path');
const fs = require('fs');

const app = express();
const db = new Database('database.db');
const SECRET = "supersecuresecret";

app.use(express.json({limit:'50mb'}));
app.use(express.static('public'));
app.use('/uploads', express.static('uploads'));

db.prepare(`CREATE TABLE IF NOT EXISTS users (
id TEXT PRIMARY KEY,
email TEXT UNIQUE,
password TEXT,
verified INTEGER DEFAULT 0,
verifyToken TEXT,
resetToken TEXT
)`).run();

db.prepare(`CREATE TABLE IF NOT EXISTS cards (
id TEXT PRIMARY KEY,
userId TEXT,
frontPath TEXT,
backPath TEXT
)`).run();

const storage = multer.diskStorage({
destination: (req,file,cb)=>cb(null,'uploads'),
filename: (req,file,cb)=>cb(null, uuidv4()+path.extname(file.originalname))
});
const upload = multer({storage});

function auth(req,res,next){
const token = req.headers.authorization;
if(!token) return res.status(401).json({error:"No token"});
try{
const decoded = jwt.verify(token.split(" ")[1], SECRET);
req.userId = decoded.id;
next();
}catch{res.status(401).json({error:"Invalid token"});}
}

app.post('/signup', async(req,res)=>{
const {email,password}=req.body;
const hash=await bcrypt.hash(password,10);
const verifyToken=uuidv4();
try{
db.prepare("INSERT INTO users VALUES (?,?,?,?,?,?)")
.run(uuidv4(),email,hash,0,verifyToken,null);
res.json({message:"Verify using token:",token:verifyToken});
}catch{res.status(400).json({error:"User exists"});}
});

app.post('/verify',(req,res)=>{
const {token}=req.body;
db.prepare("UPDATE users SET verified=1 WHERE verifyToken=?").run(token);
res.json({success:true});
});

app.post('/login',async(req,res)=>{
const {email,password}=req.body;
const user=db.prepare("SELECT * FROM users WHERE email=?").get(email);
if(!user||!user.verified) return res.status(400).json({error:"Invalid"});
if(!await bcrypt.compare(password,user.password)) return res.status(400).json({error:"Invalid"});
const token=jwt.sign({id:user.id},SECRET);
res.json({token});
});

app.post('/request-reset',(req,res)=>{
const {email}=req.body;
const resetToken=uuidv4();
db.prepare("UPDATE users SET resetToken=? WHERE email=?").run(resetToken,email);
res.json({resetToken});
});

app.post('/reset',(req,res)=>{
const {token,password}=req.body;
const hash=bcrypt.hashSync(password,10);
db.prepare("UPDATE users SET password=? WHERE resetToken=?").run(hash,token);
res.json({success:true});
});

app.post('/upload-card',auth,upload.fields([{name:'front'},{name:'back'}]),(req,res)=>{
db.prepare("INSERT INTO cards VALUES (?,?,?,?)")
.run(uuidv4(),req.userId,req.files.front[0].filename,req.files.back[0].filename);
res.json({success:true});
});

app.get('/my-cards',auth,(req,res)=>{
const cards=db.prepare("SELECT * FROM cards WHERE userId=?").all(req.userId);
res.json(cards);
});

app.listen(3000,()=>console.log("Running on http://localhost:3000"));
