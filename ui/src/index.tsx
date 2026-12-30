import { render } from 'solid-js/web';
import './styles.css';
import Root from './Root';

const root = document.getElementById('root');
if (root) {
  render(() => <Root />, root);
}
