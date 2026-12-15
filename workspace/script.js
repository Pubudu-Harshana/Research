const form = document.querySelector('form');
const usernameInput = document.querySelector('#username');
const passwordInput = document.querySelector('#password');
const usernameError = document.querySelector('#username-error');
const passwordError = document.querySelector('#password-error');

form.addEventListener('submit', (e) => {
  e.preventDefault();

  const usernameValue = usernameInput.value.trim();
  const passwordValue = passwordInput.value.trim();

  if (usernameValue === '') {
    usernameError.textContent = 'Username is required';
    usernameError.style.display = 'block';
    passwordError.style.display = 'none';
  } else if (usernameValue.length < 3) {
    usernameError.textContent = 'Username must be at least 3 characters long';
    usernameError.style.display = 'block';
    passwordError.style.display = 'none';
  } else {
    usernameError.style.display = 'none';
  }

  if (passwordValue === '') {
    passwordError.textContent = 'Password is required';
    passwordError.style.display = 'block';
    usernameError.style.display = 'none';
  } else if (passwordValue.length < 8) {
    passwordError.textContent = 'Password must be at least 8 characters long';
    passwordError.style.display = 'block';
    usernameError.style.display = 'none';
  } else {
    passwordError.style.display = 'none';
  }

  if (usernameValue !== '' && passwordValue !== '') {
    form.submit();
  }
})