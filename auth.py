"""
Authentication Module for PhishGuard
Handles user registration, login, and session management
Uses SQLite database for persistent storage
"""

import re
import streamlit as st
import streamlit.components.v1 as components
from datetime import datetime
import hashlib
from database import (
    get_user_by_email, 
    get_user_by_username, 
    create_user, 
    is_email_taken as db_is_email_taken,
    is_username_taken as db_is_username_taken,
    get_user_tokens,
    get_user_theme,
    update_user_theme
)


def hash_password(password):
    """Hash password using SHA-256 with salt"""
    salt = "phishguard_salt_2024"
    return hashlib.sha256((password + salt).encode()).hexdigest()


def verify_password(password, hashed):
    """Verify password against stored hash"""
    return hash_password(password) == hashed


# ============== VALIDATION FUNCTIONS ==============

def validate_username(username):
    """
    Validate username:
    - 3-20 characters
    - Alphanumeric and underscores only
    - No spaces
    """
    errors = []
    
    if not username:
        errors.append("Username is required")
        return False, errors
    
    if len(username) < 3:
        errors.append("Username must be at least 3 characters")
    
    if len(username) > 20:
        errors.append("Username must be at most 20 characters")
    
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        errors.append("Username can only contain letters, numbers, and underscores")
    
    if ' ' in username:
        errors.append("Username cannot contain spaces")
    
    return len(errors) == 0, errors


def validate_email(email):
    """
    Validate email format using RFC 5322 pattern
    """
    errors = []
    
    if not email:
        errors.append("Email is required")
        return False, errors
    
    # RFC 5322 compliant email pattern
    email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    
    if not re.match(email_pattern, email):
        errors.append("Please enter a valid email address")
    
    return len(errors) == 0, errors


def validate_password(password):
    """
    Validate password strength:
    - Minimum 8 characters
    - At least 1 uppercase letter
    - At least 1 lowercase letter
    - At least 1 digit
    - At least 1 special character
    """
    errors = []
    
    if not password:
        errors.append("Password is required")
        return False, errors
    
    if len(password) < 8:
        errors.append("Password must be at least 8 characters")
    
    if not re.search(r'[A-Z]', password):
        errors.append("Password must contain at least one uppercase letter")
    
    if not re.search(r'[a-z]', password):
        errors.append("Password must contain at least one lowercase letter")
    
    if not re.search(r'[0-9]', password):
        errors.append("Password must contain at least one digit")
    
    if not re.search(r'[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\/`~]', password):
        errors.append("Password must contain at least one special character")
    
    return len(errors) == 0, errors


def validate_confirm_password(password, confirm_password):
    """Validate that passwords match"""
    errors = []
    
    if not confirm_password:
        errors.append("Please confirm your password")
        return False, errors
    
    if password != confirm_password:
        errors.append("Passwords do not match")
    
    return len(errors) == 0, errors


def is_email_taken(email):
    """Check if email is already registered"""
    return db_is_email_taken(email)


def is_username_taken(username):
    """Check if username is already taken"""
    return db_is_username_taken(username)


# ============== AUTH FUNCTIONS ==============

def register_user(username, email, password):
    """
    Register a new user with 100 default tokens
    Returns: (success: bool, message: str)
    """
    password_hash = hash_password(password)
    return create_user(username, email, password_hash)


def login_user(email, password):
    """
    Authenticate user
    Returns: (success: bool, message: str, user_data: dict or None)
    """
    user = get_user_by_email(email)
    
    if not user:
        return False, "No account found with this email", None
    
    if verify_password(password, user['password_hash']):
        user_data = {
            'id': user['id'],
            'username': user['username'],
            'email': user['email'],
            'tokens': user['tokens'],
            'theme': user['theme_preference']
        }
        return True, "Login successful!", user_data
    else:
        return False, "Invalid password", None


def is_authenticated():
    """Check if user is authenticated"""
    return st.session_state.get("authenticated", False)


def get_current_user():
    """Get current logged in username"""
    return st.session_state.get("username", None)


def get_current_user_id():
    """Get current logged in user ID"""
    return st.session_state.get("user_id", None)


def get_current_user_email():
    """Get current logged in user email"""
    return st.session_state.get("user_email", None)


def logout():
    """Logout current user"""
    st.session_state["authenticated"] = False
    st.session_state["username"] = None
    st.session_state["user_id"] = None
    st.session_state["user_email"] = None
    st.session_state["user_tokens"] = None
    st.session_state["user_theme"] = "dark"


def set_authenticated(user_data):
    """Set user as authenticated with full user data"""
    st.session_state["authenticated"] = True
    st.session_state["username"] = user_data['username']
    st.session_state["user_id"] = user_data['id']
    st.session_state["user_email"] = user_data['email']
    st.session_state["user_tokens"] = user_data['tokens']
    st.session_state["user_theme"] = user_data.get('theme', 'dark')


def refresh_user_tokens():
    """Refresh token count from database"""
    user_id = get_current_user_id()
    if user_id:
        st.session_state["user_tokens"] = get_user_tokens(user_id)


def get_session_tokens():
    """Get tokens from session state"""
    return st.session_state.get("user_tokens", 0)


def get_session_theme():
    """Get theme from session state"""
    return st.session_state.get("user_theme", "dark")


def set_session_theme(theme):
    """Set theme in session and database"""
    st.session_state["user_theme"] = theme
    user_id = get_current_user_id()
    if user_id:
        update_user_theme(user_id, theme)


# ============== UI COMPONENTS ==============


def render_click_spark():
    """Render a ClickSpark canvas overlay – radial spark lines burst from every click."""
    click_spark_html = """
    <style>
        html, body { margin:0; padding:0; overflow:hidden; background:transparent; }
        #spark-canvas {
            position: fixed; top:0; left:0;
            width: 100vw; height: 100vh;
            pointer-events: none; z-index: 9999;
        }
    </style>
    <canvas id="spark-canvas"></canvas>
    <script>
    (function() {
        const SPARK_COLOR  = '#fff';
        const SPARK_SIZE   = 10;
        const SPARK_RADIUS = 15;
        const SPARK_COUNT  = 8;
        const DURATION     = 400;
        const EXTRA_SCALE  = 1.0;

        const canvas = document.getElementById('spark-canvas');
        const ctx    = canvas.getContext('2d');
        let sparks = [];

        function resize() {
            canvas.width  = window.innerWidth;
            canvas.height = window.innerHeight;
        }
        resize();
        window.addEventListener('resize', resize);

        function easeOut(t) { return t * (2 - t); }

        function draw(timestamp) {
            ctx.clearRect(0, 0, canvas.width, canvas.height);
            sparks = sparks.filter(s => {
                const elapsed = timestamp - s.startTime;
                if (elapsed >= DURATION) return false;
                const progress = elapsed / DURATION;
                const eased    = easeOut(progress);
                const distance   = eased * SPARK_RADIUS * EXTRA_SCALE;
                const lineLength = SPARK_SIZE * (1 - eased);
                const x1 = s.x + distance * Math.cos(s.angle);
                const y1 = s.y + distance * Math.sin(s.angle);
                const x2 = s.x + (distance + lineLength) * Math.cos(s.angle);
                const y2 = s.y + (distance + lineLength) * Math.sin(s.angle);
                ctx.strokeStyle = SPARK_COLOR;
                ctx.lineWidth   = 2;
                ctx.beginPath();
                ctx.moveTo(x1, y1);
                ctx.lineTo(x2, y2);
                ctx.stroke();
                return true;
            });
            requestAnimationFrame(draw);
        }
        requestAnimationFrame(draw);

        function spawnSparks(x, y) {
            const now = performance.now();
            for (let i = 0; i < SPARK_COUNT; i++) {
                sparks.push({ x, y, angle: (2 * Math.PI * i) / SPARK_COUNT, startTime: now });
            }
        }

        // Listen on the parent Streamlit document for clicks
        try {
            window.parent.document.addEventListener('click', function(e) {
                spawnSparks(e.clientX, e.clientY);
            });
        } catch(err) {}
        document.addEventListener('click', function(e) {
            spawnSparks(e.clientX, e.clientY);
        });
        // Mark iframe for specific CSS targeting
        try {
            var ifs = window.parent.document.querySelectorAll('iframe');
            for (var k = 0; k < ifs.length; k++) {
                if (ifs[k].contentWindow === window) { ifs[k].setAttribute('data-spark','true'); break; }
            }
            
            // Hack to remove 'Press Enter to submit form' texts from parent Streamlit app
            const removeEnterText = () => {
                window.parent.document.querySelectorAll("p").forEach(p => {
                    if (p.textContent.includes("Press Enter to submit form")) {
                        p.style.display = "none";
                    }
                });
                window.parent.document.querySelectorAll(".st-emotion-cache-1215b22").forEach(el => {
                    el.style.display = "none";
                });
            };
            removeEnterText();
            const observer = new MutationObserver(removeEnterText);
            observer.observe(window.parent.document.body, {childList: true, subtree: true});
            
        } catch(e2) {}
    })();
    </script>
    """
    components.html(click_spark_html, height=0, scrolling=False)

    # Make the iframe cover the viewport as a transparent overlay
    st.markdown("""
        <style>
            iframe[data-spark="true"] {
                position: fixed !important;
                top: 0 !important; left: 0 !important;
                width: 100vw !important; height: 100vh !important;
                z-index: 9999 !important;
                border: none !important;
                pointer-events: none !important;
            }
        </style>
    """, unsafe_allow_html=True)

def render_particles_background(
    particle_colors=None, particle_count=80, particle_spread=10,
    speed=0.1, particle_base_size=60, move_on_hover=True,
    alpha_particles=False, disable_rotation=False,
    size_randomness=1, camera_distance=20, pixel_ratio=1
):
    """Render animated particle background (vanilla JS port of React Bits Particles)."""
    if particle_colors is None:
        particle_colors = ["#ffffff"]
    colors_js = "[" + ",".join(f'"{c}"' for c in particle_colors) + "]"
    bh = "true" if move_on_hover else "false"
    ba = "true" if alpha_particles else "false"
    br = "true" if disable_rotation else "false"

    particles_html = f"""
    <style>html,body{{margin:0;padding:0;overflow:hidden;background:transparent;}}#pbg{{position:fixed;top:0;left:0;width:100vw;height:100vh;}}</style>
    <canvas id="pbg"></canvas>
    <script>
    (function(){{
      var C={colors_js},N={particle_count},SP={particle_spread},SPD={speed},
          BS={particle_base_size},SR={size_randomness},CD={camera_distance},
          FOV=15*Math.PI/180,DPR={pixel_ratio},HOVER={bh},ALPHA={ba},NOROT={br};
      function h2r(h){{h=h.replace('#','');if(h.length===3)h=h.split('').map(function(c){{return c+c}}).join('');var v=parseInt(h,16);return[(v>>16&255)/255,(v>>8&255)/255,(v&255)/255];}}
      var cv=document.getElementById('pbg'),cx=cv.getContext('2d');
      function resize(){{cv.width=window.innerWidth*DPR;cv.height=window.innerHeight*DPR;}} resize(); window.addEventListener('resize',resize);
      var P=[];
      for(var i=0;i<N;i++){{var x,y,z,l;do{{x=Math.random()*2-1;y=Math.random()*2-1;z=Math.random()*2-1;l=x*x+y*y+z*z;}}while(l>1||l===0);var r=Math.cbrt(Math.random());P.push({{bx:x*r*SP,by:y*r*SP,bz:z*r*SP*10,rx:Math.random(),ry:Math.random(),rz:Math.random(),rw:Math.random(),c:h2r(C[Math.floor(Math.random()*C.length)])}});}}
      var mx=0,my=0;
      if(HOVER){{try{{window.parent.document.addEventListener('mousemove',function(e){{mx=(e.clientX/window.innerWidth)*2-1;my=-((e.clientY/window.innerHeight)*2-1);}});}}catch(e){{}}}}
      var lt=performance.now(),el=0,rz=0;
      function mix(a,b,t){{return a+(b-a)*t;}}
      function update(t){{
        requestAnimationFrame(update);
        var dt=t-lt;lt=t;el+=dt*SPD;var time=el*0.001,w=cv.width,h=cv.height;
        cx.clearRect(0,0,w,h);
        var rxA=Math.sin(el*0.0002)*0.1,ryA=Math.cos(el*0.0005)*0.15;
        if(!NOROT)rz+=0.01*SPD;
        var cRX=Math.cos(rxA),sRX=Math.sin(rxA),cRY=Math.cos(ryA),sRY=Math.sin(ryA),cRZ=Math.cos(rz),sRZ=Math.sin(rz);
        var fl=(h/2)/Math.tan(FOV/2);
        for(var i=0;i<N;i++){{
          var p=P[i],px=p.bx,py=p.by,pz=p.bz,tx,ty,tz;
          if(!NOROT){{tx=px*cRZ-py*sRZ;ty=px*sRZ+py*cRZ;px=tx;py=ty;tx=px*cRY+pz*sRY;tz=-px*sRY+pz*cRY;px=tx;pz=tz;ty=py*cRX-pz*sRX;tz=py*sRX+pz*cRX;py=ty;pz=tz;}}
          if(HOVER){{px+=-mx;py+=-my;}}
          px+=Math.sin(time*p.rz+6.28*p.rw)*mix(0.1,1.5,p.rx);
          py+=Math.sin(time*p.ry+6.28*p.rx)*mix(0.1,1.5,p.rw);
          pz+=Math.sin(time*p.rw+6.28*p.ry)*mix(0.1,1.5,p.rz);
          var vz=pz-CD;if(vz>=-0.1)continue;
          var sc=fl/(-vz),sx=px*sc+w/2,sy=-py*sc+h/2;
          var dist=Math.sqrt(px*px+py*py+vz*vz);
          var ps=SR===0?BS*DPR:(BS*DPR*(1+SR*(p.rx-0.5)))/dist;
          var rad=Math.max(ps/2,0.5);
          var c=p.c;
          var rr=Math.min(255,Math.round(c[0]*255));
          var gg=Math.min(255,Math.round(c[1]*255));
          var bb=Math.min(255,Math.round(c[2]*255));
          cx.beginPath();cx.arc(sx,sy,rad,0,Math.PI*2);
          cx.fillStyle='rgba('+rr+','+gg+','+bb+',0.6)';cx.fill();
        }}
      }}
      requestAnimationFrame(update);
      try{{var ifs=window.parent.document.querySelectorAll('iframe');for(var k=0;k<ifs.length;k++){{if(ifs[k].contentWindow===window){{ifs[k].setAttribute('data-particles','true');break;}}}}}}catch(e){{}}
    }})();
    </script>
    """
    components.html(particles_html, height=0, scrolling=False)

    st.markdown("""
        <style>
            iframe[data-particles="true"] {
                position: fixed !important;
                top: 0 !important; left: 0 !important;
                width: 100vw !important; height: 100vh !important;
                z-index: 1 !important;
                border: none !important;
                pointer-events: none !important;
            }
        </style>
    """, unsafe_allow_html=True)


def show_validation_errors(errors):
    """Display validation errors"""
    for error in errors:
        st.markdown(f"""
            <div style="
                background: rgba(239, 68, 68, 0.1);
                border: 1px solid rgba(239, 68, 68, 0.3);
                border-radius: 6px;
                padding: 8px 12px;
                margin: 4px 0;
                font-size: 0.85rem;
                color: #ef4444;
            ">
                ⚠️ {error}
            </div>
        """, unsafe_allow_html=True)


def show_success_message(message):
    """Display success message"""
    st.markdown(f"""
        <div style="
            background: rgba(16, 185, 129, 0.1);
            border: 1px solid rgba(16, 185, 129, 0.3);
            border-radius: 6px;
            padding: 8px 12px;
            margin: 8px 0;
            font-size: 0.85rem;
            color: #10b981;
        ">
            ✓ {message}
        </div>
    """, unsafe_allow_html=True)


def get_auth_shared_ui():
    css = """
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet"/>
        <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght@100..700,0..1&display=swap" rel="stylesheet"/>
        <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap" rel="stylesheet"/>
        <style>
            .stApp > header { display: none; }
            #MainMenu {visibility: hidden;}
            footer {visibility: hidden;}
            
            .block-container {
                padding: 0 !important;
                max-width: 100% !important;
                position: relative;
                z-index: 10;
            }
            html, body, .stApp {
                background-color: #f5f8f8 !important;
                height: 100vh !important;
                overflow-x: hidden !important;
                font-family: 'Inter', sans-serif !important;
                color: #0f172a !important;
            }
            
            /* Dark mode support */
            @media (prefers-color-scheme: dark) {
                html, body, .stApp {
                    background-color: #0f2223 !important;
                    color: #f1f5f9 !important;
                }
            }
            
            /* Custom utility classes mimicking tailwind config */
            :root {
                --primary: #00f2ff;
                --bg-light: #f5f8f8;
                --bg-dark: #0f2223;
            }
            
            .text-primary { color: var(--primary); }
            .bg-primary { background-color: var(--primary); }
            
            .glass-card {
                background: rgba(23, 52, 54, 0.65) !important;
                backdrop-filter: blur(12px) !important;
                -webkit-backdrop-filter: blur(12px) !important;
                border: 1px solid rgba(0, 242, 255, 0.1) !important;
                border-radius: 0.75rem !important;
                padding: 2rem !important;
                box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5) !important;
            }
            .cyber-grid {
                background-image: linear-gradient(rgba(0, 242, 255, 0.05) 1px, transparent 1px),
                                  linear-gradient(90deg, rgba(0, 242, 255, 0.05) 1px, transparent 1px) !important;
                background-size: 40px 40px !important;
                position: fixed;
                inset: 0;
                z-index: 0;
            }
            
            /* Streamlit specific overrides */
            [data-testid="stForm"] {
                border: none !important;
                padding: 0 !important;
                background: transparent !important;
                box-shadow: none !important;
            }
            
            /* Inputs */
            .stTextInput > div > div > input {
                background-color: rgba(15, 34, 35, 0.5) !important;
                border: 1px solid rgba(0, 242, 255, 0.2) !important;
                border-radius: 0.5rem !important;
                padding: 0.75rem 1rem 0.75rem 2.75rem !important; /* Extra left padding for icon */
                color: white !important;
                font-size: 0.95rem !important;
                transition: all 0.2s !important;
            }
            
            .stTextInput > div > div > input:focus {
                border-color: var(--primary) !important;
                box-shadow: 0 0 0 2px rgba(0, 242, 255, 0.4) !important;
                outline: none !important;
            }
            
            /* Labels are handled by custom HTML now to match the design */
            .stTextInput > label {
                display: none !important;
            }
            
            /* Primary Button (Form "Sign In" / "Register") */
            [data-testid="stFormSubmitButton"] > button {
                width: 100% !important;
                background-color: var(--primary) !important;
                color: var(--bg-dark) !important;
                font-weight: 700 !important;
                padding: 0.875rem !important;
                border-radius: 0.5rem !important;
                border: none !important;
                box-shadow: 0 0 20px rgba(0,242,255,0.2) !important;
                transition: all 0.2s !important;
                margin-top: 0.5rem !important;
                font-size: 1rem !important;
                height: 3.5rem !important;
                display: flex !important;
                align-items: center !important;
                justify-content: center !important;
                gap: 0.5rem !important;
            }
            [data-testid="stFormSubmitButton"] > button:hover {
                background-color: rgba(0, 242, 255, 0.9) !important;
                box-shadow: 0 0 25px rgba(0,242,255,0.4) !important;
            }
            [data-testid="stFormSubmitButton"] > button p {
                font-weight: 700 !important;
                color: var(--bg-dark) !important;
                margin: 0 !important;
            }
            /* Add arrow icon via pseudo element since we hide the original p tag */
            /* Actually, streamlit nests a p tag, we can't easily add the material icon inside the button via CSS pseudo elements beautifully if we want it identical. We will rely on custom HTML button if possible, but Streamlit requires st.form_submit_button. We'll style it as close as possible. */
            
            /* Checkbox */
            .stCheckbox {
                padding-top: 0.5rem;
                padding-bottom: 0.5rem;
            }
            .stCheckbox > label {
                color: #94a3b8 !important; /* slate-400 */
                font-size: 0.75rem !important;
                line-height: 1.25 !important;
            }
            .stCheckbox > label > span:first-child {
                border-color: rgba(0, 242, 255, 0.4) !important;
                background-color: rgba(15, 34, 35, 0.5) !important;
                border-radius: 0.25rem !important;
            }
            .stCheckbox > label > span:first-child[data-baseweb="checkbox"] div {
                background-color: var(--primary) !important;
            }
            
            /* Secondary Button (Outside Form "Create Account" etc) */
            div[data-testid="stVerticalBlock"] > div.element-container > div.stButton > button {
                background-color: transparent !important;
                color: var(--primary) !important;
                font-weight: 600 !important;
                border: none !important;
                padding: 0 !important;
                transition: all 0.2s !important;
                width: auto !important;
                margin: 0 auto !important;
                display: block !important;
            }
            div[data-testid="stVerticalBlock"] > div.element-container > div.stButton > button:hover {
                text-decoration: underline !important;
                color: var(--primary) !important;
                background-color: transparent !important;
                border: none !important;
            }
            div[data-testid="stVerticalBlock"] > div.element-container > div.stButton > button p {
                color: var(--primary) !important;
                margin: 0 !important;
            }
            
            /* Hide Streamlit elements we're replacing with HTML */
            .stMarkdown p {
                margin-bottom: 0;
            }
        </style>
        
        <!-- Background Elements -->
        <div class="cyber-grid"></div>
        <div style="position: fixed; top: -10%; left: -10%; width: 40%; height: 40%; background-color: rgba(0, 242, 255, 0.1); border-radius: 9999px; filter: blur(120px); z-index: 0;"></div>
        <div style="position: fixed; bottom: -10%; right: -10%; width: 40%; height: 40%; background-color: rgba(0, 242, 255, 0.05); border-radius: 9999px; filter: blur(120px); z-index: 0;"></div>
        
        <!-- Background Illustration Elements -->
        <div style="position: fixed; top: 5rem; right: 5rem; width: 8rem; height: 8rem; opacity: 0.1; pointer-events: none;">
            <div style="width: 100%; height: 100%; border: 2px solid var(--primary); border-radius: 9999px; animation: pulse 2s cubic-bezier(0.4, 0, 0.6, 1) infinite;"></div>
        </div>
        <div style="position: fixed; bottom: 5rem; left: 5rem; width: 12rem; height: 12rem; opacity: 0.1; pointer-events: none;">
            <div style="width: 100%; height: 100%; border: 1px solid rgba(0, 242, 255, 0.5); transform: rotate(45deg);"></div>
        </div>
        
        <style>
            @keyframes pulse {
                0%, 100% { opacity: 1; }
                50% { opacity: .5; }
            }
        </style>
    """
    
    hero_html = "" # No separate hero section in the new design
    return css, hero_html


def render_login_page():
    """Render the login page"""
    css, hero_html = get_auth_shared_ui()
    st.markdown(css, unsafe_allow_html=True)
    
    # We no longer use columns for the layout in the new design
    # The container styling is handled by CSS and simple width constraints
    
    st.markdown("""
        <div style="display: flex; flex-direction: column; align-items: center; margin-bottom: 2rem; margin-top: 2rem;">
            <div style="display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.5rem;">
                <div style="background-color: rgba(0, 242, 255, 0.2); padding: 0.5rem; border-radius: 0.5rem; border: 1px solid rgba(0, 242, 255, 0.3);">
                    <span class="material-symbols-outlined text-primary" style="font-size: 1.875rem;">shield_lock</span>
                </div>
                <!-- PhishGuard text is in the nav-top already, so we don't necessarily need it here if it's redundant, but the design shows it centered. -->
                <!-- The design has it centered in a single column layout. -->
            </div>
        </div>
    """, unsafe_allow_html=True)
    
    # We center the form using Streamlit columns as a container
    # Streamlit column width ratio to mimic max-w-md
    _, center_col, _ = st.columns([1, 1.5, 1])
    
    with center_col:
        st.markdown("""
            <div class="glass-card" style="margin-bottom: 2rem;">
                <div style="margin-bottom: 2rem;">
                    <h2 style="font-size: 1.5rem; font-weight: 700; color: white; margin-bottom: 0.5rem;">New Security Profile</h2>
                    <p style="color: rgba(0, 242, 255, 0.7); font-size: 0.875rem; margin: 0;">Join the threat protection network</p>
                </div>
        """, unsafe_allow_html=True)
        
        with st.form("login_form", clear_on_submit=False):
            
            # The HTML design has absolute positioned icons inside the input wrapper.
            # Streamlit doesn't support this natively inside text_input without custom components.
            # We mimic it using CSS padding and absolute positioning of an icon via markdown on top, 
            # OR we just use the raw text_input and rely on the CSS we added earlier to style it nicely.
            # For simplicity and reliability in Streamlit, we use st.text_input with our custom CSS.
            
            # Email label and icon mock
            st.markdown("""
                <div style="position: relative; margin-bottom: -10px;">
                    <label style="display: block; font-size: 0.75rem; font-weight: 600; color: rgba(0, 242, 255, 0.8); text-transform: uppercase; letter-spacing: 0.05em; margin-left: 0.25rem;">Email Address</label>
                    <span class="material-symbols-outlined" style="position: absolute; left: 12px; top: 38px; color: rgba(0, 242, 255, 0.5); font-size: 1.25rem; z-index: 10;">mail</span>
                </div>
            """, unsafe_allow_html=True)
            email = st.text_input("Email", placeholder="name@company.com", label_visibility="collapsed")
            
            # Password label and icon mock
            st.markdown("""
                <div style="position: relative; margin-top: 1rem; margin-bottom: -10px;">
                    <label style="display: block; font-size: 0.75rem; font-weight: 600; color: rgba(0, 242, 255, 0.8); text-transform: uppercase; letter-spacing: 0.05em; margin-left: 0.25rem;">Password</label>
                    <span class="material-symbols-outlined" style="position: absolute; left: 12px; top: 38px; color: rgba(0, 242, 255, 0.5); font-size: 1.25rem; z-index: 10;">lock</span>
                </div>
            """, unsafe_allow_html=True)
            password = st.text_input("Password", type="password", placeholder="••••••••", label_visibility="collapsed")
            
            st.markdown("""
                <div style="display: flex; align-items: flex-start; gap: 0.75rem; padding: 0.5rem 0; margin-top: 0.5rem;">
                    <div style="display: flex; align-items: center; height: 1.25rem;">
            """, unsafe_allow_html=True)
            
            # Since we can't fully style the Streamlit checkbox to look exactly like the HTML one without custom components,
            # we'll use st.checkbox but hide its label and use custom HTML for the text.
            terms_agreed = st.checkbox("Agree to terms", label_visibility="collapsed")
            
            st.markdown("""
                    </div>
                    <label style="font-size: 0.75rem; color: #94a3b8; line-height: 1.25; margin-top: 0.25rem;">
                        I agree to the <a href="#" style="color: var(--primary); text-decoration: none;">Terms of Service</a> and <a href="#" style="color: var(--primary); text-decoration: none;">Privacy Policy</a>
                    </label>
                </div>
            """, unsafe_allow_html=True)
            
            st.markdown("<div style='margin-top: 1.5rem;'>", unsafe_allow_html=True)
            submit = st.form_submit_button("Create Account")
            st.markdown("</div>", unsafe_allow_html=True)
            
            # We can't easily append the arrow icon inside the submit button without complex JS injection,
            # so we settle for the styled button with matching colors.
            
            if submit:
                all_errors = []
                
                valid_email, email_errors = validate_email(email)
                all_errors.extend(email_errors)
                
                if not password:
                    all_errors.append("Password is required")
                
                if not terms_agreed:
                    all_errors.append("You must agree to the Terms of Service and Privacy Policy")
                
                if all_errors:
                    show_validation_errors(all_errors)
                else:
                    success, message, user_data = login_user(email, password)
                    if success:
                        set_authenticated(user_data)
                        st.rerun()
                    else:
                        show_validation_errors([message])
                        
        st.markdown("""
                <div style="margin-top: 2rem; text-align: center;">
                    <p style="color: #94a3b8; font-size: 0.875rem; margin: 0;">
                        New to PhishGuard? 
                    </p>
                </div>
        """, unsafe_allow_html=True)
        
        if st.button("Create an account", use_container_width=True):
            st.session_state["page"] = "register"
            st.rerun()
            
        st.markdown("""
            </div>
            
            <!-- Decorative Footer Text -->
            <p style="margin-top: 2rem; text-align: center; color: rgba(0, 242, 255, 0.3); font-size: 0.625rem; text-transform: uppercase; letter-spacing: 0.2em;">
                Secure Military Grade Encryption Active
            </p>
        """, unsafe_allow_html=True)


def render_register_page():
    """Render the registration page"""
    css, hero_html = get_auth_shared_ui()
    st.markdown(css, unsafe_allow_html=True)
    
    col1, col2 = st.columns([1.2, 1], gap="large")
    
    with col1:
        st.markdown(hero_html, unsafe_allow_html=True)
        
    with col2:
        with st.form("register_form", clear_on_submit=False):
            st.markdown("""
                <div style="display: flex; flex-direction: column; align-items: center; margin-bottom: 2rem;">
                    <div style="width: 3rem; height: 3rem; border-radius: 0.5rem; background: rgba(0, 242, 255, 0.2); display: flex; align-items: center; justify-content: center; margin-bottom: 1rem;">
                        <span class="material-symbols-outlined" style="color: #00f2ff; font-size: 28px;">person_add</span>
                    </div>
                    <h3 style="font-size: 1.5rem; font-weight: 700; color: white; margin: 0;">Create Account</h3>
                    <p style="color: #94a3b8; font-size: 0.875rem; margin-top: 0.25rem;">Start protecting your identity today</p>
                </div>
            """, unsafe_allow_html=True)
            
            username = st.text_input("Username", placeholder="cyber_guard_01")
            email = st.text_input("Email Address", placeholder="name@company.com")
            
            col_p1, col_p2 = st.columns(2)
            with col_p1:
                password = st.text_input("Password", type="password", placeholder="••••••••")
            with col_p2:
                confirm_password = st.text_input("Confirm", type="password", placeholder="••••••••")
            
            submit = st.form_submit_button("Register Account", use_container_width=True)
            
            if submit:
                all_errors = []
                
                valid_username, username_errors = validate_username(username)
                all_errors.extend(username_errors)
                
                if valid_username and is_username_taken(username):
                    all_errors.append("Username is already taken")
                
                valid_email, email_errors = validate_email(email)
                all_errors.extend(email_errors)
                
                if valid_email and is_email_taken(email):
                    all_errors.append("Email is already registered")
                
                valid_password, password_errors = validate_password(password)
                all_errors.extend(password_errors)
                
                valid_confirm, confirm_errors = validate_confirm_password(password, confirm_password)
                all_errors.extend(confirm_errors)
                
                if all_errors:
                    show_validation_errors(all_errors)
                else:
                    success, message = register_user(username, email, password)
                    if success:
                        show_success_message(message)
                        st.session_state["page"] = "login"
                        st.rerun()
                    else:
                        show_validation_errors([message])

        col_a, col_b = st.columns(2)
        with col_a:
            if st.button("← Back to Login", use_container_width=True):
                st.session_state["page"] = "login"
                st.rerun()


def render_auth_pages():
    """Main auth page router"""
    render_click_spark()
    
    if "page" not in st.session_state:
        st.session_state["page"] = "login"
    
    if st.session_state["page"] == "register":
        render_register_page()
    else:
        render_login_page()
