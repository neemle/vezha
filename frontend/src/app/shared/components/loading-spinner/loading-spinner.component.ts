import { Component, input } from '@angular/core';
import { NzSpinModule } from 'ng-zorro-antd/spin';

@Component({
  selector: 'app-loading-spinner',
  standalone: true,
  imports: [NzSpinModule],
  templateUrl: './loading-spinner.component.html',
  styleUrl: './loading-spinner.component.scss',
})
export class LoadingSpinnerComponent {
  readonly diameter = input(48);
  readonly message = input('');
  readonly size = input<'small' | 'default' | 'large'>('default');
}
